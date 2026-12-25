//===- CodeLayout.cpp - cdsort from llvm's Utils/CodeLayout.cpp -----------===//

// The Cache-Directed Sort of a call graph and the types it uses. The
// arithmetic is LLVM's, expression by expression: the order must be the same.

#include "Support/CodeLayout.h"
#include <cmath>
#include <set>
#include <tuple>

using namespace lld;

using namespace lld::elf;
using namespace lld::elf::codelayout;

namespace {
// Epsilon for comparison of doubles.
constexpr double EPS = 1e-8;

// LLVM's CDSortConfig defaults: the -cdsort-* options are not accepted.
/// The size of the cache.
constexpr unsigned CacheEntries = 16;
/// The size of a line in the cache.
constexpr unsigned CacheSize = 2048;
/// The maximum size of a chain to create.
constexpr unsigned MaxChainSize = 128;
/// The power exponent for the distance-based locality.
constexpr double DistancePower = 0.25;
/// The scale factor for the frequency-based locality.
constexpr double FrequencyScale = 0.25;

struct JumpT;
struct ChainT;
struct ChainEdge;

/// A node in the graph: a function of the call graph.
struct NodeT {
  // The original index of the node in graph.
  size_t Index;
  // The size of the node in the binary.
  uint64_t Size;
  // The execution count of the node in the profile data.
  uint64_t ExecutionCount;
  // The current chain of the node.
  ChainT *CurChain = nullptr;
  // The offset of the node in the merge being scored.
  uint64_t EstimatedAddr = 0;
  std::vector<JumpT *> OutJumps, InJumps;
};

/// An arc in the graph: a call between two nodes.
struct JumpT {
  NodeT *Source, *Target;
  uint64_t ExecutionCount;
  // The offset of the jump from the source node.
  uint64_t Offset;
};

/// A chain (ordered sequence) of nodes in the graph.
struct ChainT {
  ChainT(uint64_t Id, NodeT *Node)
      : Id(Id), ExecutionCount(Node->ExecutionCount), Size(Node->Size),
        Nodes(1, Node) {}

  ChainEdge *getEdge(ChainT *Other) const {
    for (const auto &[Chain, Edge] : Edges)
      if (Chain == Other)
        return Edge;
    return nullptr;
  }

  void mergeEdges(ChainT *Other);

  // Unique chain identifier.
  uint64_t Id;
  // The total execution count of the chain. Since the execution count of
  // a basic block is uint64_t, using doubles here to avoid overflow.
  double ExecutionCount;
  // The total size of the chain.
  uint64_t Size;
  std::vector<NodeT *> Nodes;
  // Adjacent chains and corresponding edges (lists of jumps).
  std::vector<std::pair<ChainT *, ChainEdge *>> Edges;
};

/// The jumps between two chains: merging chains combines their edges, so
/// that there is at most one edge between a pair of chains.
struct ChainEdge {
  ChainEdge(JumpT *Jump)
      : SrcChain(Jump->Source->CurChain), DstChain(Jump->Target->CurChain),
        Jumps(1, Jump) {}

  bool isSelfEdge() const { return SrcChain == DstChain; }

  ChainT *SrcChain, *DstChain;
  // Original jumps in the binary with corresponding execution counts.
  std::vector<JumpT *> Jumps;
  // The cached gain of concatenating the two chains, and the better order.
  double Gain = -1.0;
  bool SrcFirst = true;
};

void ChainT::mergeEdges(ChainT *Other) {
  // Update edges adjacent to chain Other.
  for (const auto &[DstChain, DstEdge] : Other->Edges) {
    ChainT *TargetChain = DstChain == Other ? this : DstChain;
    ChainEdge *CurEdge = getEdge(TargetChain);
    if (CurEdge == nullptr) {
      if (DstEdge->SrcChain == Other)
        DstEdge->SrcChain = this;
      if (DstEdge->DstChain == Other)
        DstEdge->DstChain = this;
      Edges.emplace_back(TargetChain, DstEdge);
      if (DstChain != this && DstChain != Other)
        DstChain->Edges.emplace_back(this, DstEdge);
    } else {
      CurEdge->Jumps.insert(CurEdge->Jumps.end(), DstEdge->Jumps.begin(),
                            DstEdge->Jumps.end());
      DstEdge->Jumps.clear();
    }
    // Cleanup leftover edge.
    if (DstChain != Other)
      std::erase_if(DstChain->Edges, [&](auto &E) { return E.first == Other; });
  }
}

/// The implementation of the Cache-Directed Sort (CDSort) algorithm for
/// ordering functions represented by a call graph.
struct CDSortImpl {
  CDSortImpl(ArrayRef<uint64_t> NodeSizes, ArrayRef<EdgeCount> EdgeCounts)
      : NumNodes(NodeSizes.size()) {
    // Initialize nodes. A node is executed as often as it is called.
    AllNodes.reserve(NumNodes);
    for (uint64_t Node = 0; Node < NumNodes; Node++)
      AllNodes.push_back({Node, std::max<uint64_t>(NodeSizes[Node], 1ULL), 0});
    for (const EdgeCount &E : EdgeCounts)
      AllNodes[E.dst].ExecutionCount += E.count;
    for (const NodeT &Node : AllNodes) {
      TotalSamples += Node.ExecutionCount;
      if (Node.ExecutionCount > 0)
        TotalSize += Node.Size;
    }

    // Initialize jumps between the nodes.
    AllJumps.reserve(EdgeCounts.size());
    for (auto [Pred, Succ, Count] : EdgeCounts) {
      NodeT &PredNode = AllNodes[Pred];
      NodeT &SuccNode = AllNodes[Succ];
      // Assume that the jump is at the middle of the function: the profile data
      // does not contain jump offsets.
      AllJumps.push_back(
          {&PredNode, &SuccNode, Count, (NodeSizes[Pred] + 1) / 2});
      SuccNode.InJumps.push_back(&AllJumps.back());
      PredNode.OutJumps.push_back(&AllJumps.back());
      // Adjust execution counts.
      PredNode.ExecutionCount = std::max(PredNode.ExecutionCount, Count);
      SuccNode.ExecutionCount = std::max(SuccNode.ExecutionCount, Count);
    }

    // Initialize chains.
    AllChains.reserve(NumNodes);
    for (NodeT &Node : AllNodes) {
      // Adjust execution counts.
      uint64_t InCount = 0, OutCount = 0;
      for (JumpT *Jump : Node.InJumps)
        InCount += Jump->ExecutionCount;
      for (JumpT *Jump : Node.OutJumps)
        OutCount += Jump->ExecutionCount;
      Node.ExecutionCount = std::max({Node.ExecutionCount, InCount, OutCount});
      // Create chain.
      AllChains.emplace_back(Node.Index, &Node);
      Node.CurChain = &AllChains.back();
    }

    // Initialize chain edges.
    AllEdges.reserve(AllJumps.size());
    for (NodeT &PredNode : AllNodes) {
      for (JumpT *Jump : PredNode.OutJumps) {
        NodeT *SuccNode = Jump->Target;
        ChainEdge *CurEdge = PredNode.CurChain->getEdge(SuccNode->CurChain);
        // This edge is already present in the graph.
        if (CurEdge != nullptr) {
          CurEdge->Jumps.push_back(Jump);
          continue;
        }
        // This is a new edge.
        AllEdges.emplace_back(Jump);
        PredNode.CurChain->Edges.emplace_back(SuccNode->CurChain,
                                              &AllEdges.back());
        SuccNode->CurChain->Edges.emplace_back(PredNode.CurChain,
                                               &AllEdges.back());
      }
    }
  }

  /// Merge pairs of chains while there is an improvement in the objective.
  void mergeChainPairs() {
    // Create a priority queue containing all edges ordered by the merge gain.
    auto GainComparator = [](ChainEdge *L, ChainEdge *R) {
      return std::make_tuple(-L->Gain, L->SrcChain->Id, L->DstChain->Id) <
             std::make_tuple(-R->Gain, R->SrcChain->Id, R->DstChain->Id);
    };
    std::set<ChainEdge *, decltype(GainComparator)> Queue(GainComparator);

    // Insert the edges into the queue.
    for (NodeT &Node : AllNodes) {
      if (Node.ExecutionCount == 0)
        continue;
      for (const auto &[_, Edge] : Node.CurChain->Edges) {
        // Ignore self-edges.
        if (Edge->isSelfEdge())
          continue;
        // Ignore already processed edges.
        if (Edge->Gain != -1.0)
          continue;

        setBestMergeGain(Edge);
        if (Edge->Gain > EPS)
          Queue.insert(Edge);
      }
    }

    // Merge the chains while the gain of merging is positive.
    while (!Queue.empty()) {
      // Extract the best (top) edge for merging.
      ChainEdge *BestEdge = *Queue.begin();
      Queue.erase(Queue.begin());
      ChainT *BestSrcChain = BestEdge->SrcChain;
      ChainT *BestDstChain = BestEdge->DstChain;

      // Remove outdated edges from the queue.
      for (const auto &[_, ChainEdge] : BestSrcChain->Edges)
        Queue.erase(ChainEdge);
      for (const auto &[_, ChainEdge] : BestDstChain->Edges)
        Queue.erase(ChainEdge);

      // Merge the best pair of chains.
      mergeChains(BestSrcChain, BestDstChain, BestEdge->SrcFirst);

      // Insert newly created edges into the queue.
      for (const auto &[_, Edge] : BestSrcChain->Edges) {
        // Ignore loop edges.
        if (Edge->isSelfEdge())
          continue;
        if (Edge->SrcChain->Nodes.size() + Edge->DstChain->Nodes.size() >
            MaxChainSize)
          continue;

        setBestMergeGain(Edge);
        if (Edge->Gain > EPS)
          Queue.insert(Edge);
      }
    }
  }

  /// Caches in Edge the better of the two ways of concatenating its chains.
  void setBestMergeGain(ChainEdge *Edge) {
    ChainT *SrcChain = Edge->SrcChain;
    ChainT *DstChain = Edge->DstChain;
    // This doesn't depend on the order of the chains.
    double FreqGain = freqBasedLocalityGain(SrcChain, DstChain);
    Edge->Gain = -1.0;
    Edge->SrcFirst = true;
    for (bool SrcFirst : {true, false}) {
      ChainT *First = SrcFirst ? SrcChain : DstChain;
      ChainT *Second = SrcFirst ? DstChain : SrcChain;
      double DistGain = distBasedLocalityGain(First, Second, Edge->Jumps);
      double Gain = DistGain + FrequencyScale * FreqGain;
      // Scale the result to increase the importance of merging short chains.
      if (Gain >= 0.0)
        Gain /= std::min(SrcChain->Size, DstChain->Size);

      // When forward and backward gains are the same, prioritize merging that
      // preserves the original order of the functions in the binary.
      if (std::abs(Edge->Gain - Gain) < EPS ? First->Id < Second->Id
                                            : Gain > Edge->Gain + EPS) {
        Edge->Gain = Gain;
        Edge->SrcFirst = SrcFirst;
      }
    }
  }

  /// Compute the change of the frequency locality after merging the chains.
  double freqBasedLocalityGain(ChainT *ChainPred, ChainT *ChainSucc) const {
    auto missProbability = [&](double ChainDensity) {
      double PageSamples = ChainDensity * CacheSize;
      if (PageSamples >= TotalSamples)
        return 0.0;
      double P = PageSamples / TotalSamples;
      return pow(1.0 - P, static_cast<double>(CacheEntries));
    };

    // Cache misses on the chains before merging.
    double CurScore =
        ChainPred->ExecutionCount *
            missProbability(ChainPred->ExecutionCount / ChainPred->Size) +
        ChainSucc->ExecutionCount *
            missProbability(ChainSucc->ExecutionCount / ChainSucc->Size);

    // Cache misses on the merged chain
    double MergedCounts = ChainPred->ExecutionCount + ChainSucc->ExecutionCount;
    double MergedSize = ChainPred->Size + ChainSucc->Size;
    double MergedDensity = MergedCounts / MergedSize;
    double NewScore = MergedCounts * missProbability(MergedDensity);

    return CurScore - NewScore;
  }

  /// Compute the distance locality for a jump / call.
  double distScore(uint64_t SrcAddr, uint64_t DstAddr, uint64_t Count) const {
    uint64_t Dist = SrcAddr <= DstAddr ? DstAddr - SrcAddr : SrcAddr - DstAddr;
    double D = Dist == 0 ? 0.1 : static_cast<double>(Dist);
    return static_cast<double>(Count) * std::pow(D, -DistancePower);
  }

  /// Compute the change of the distance locality after merging the chains.
  double distBasedLocalityGain(const ChainT *First, const ChainT *Second,
                               const std::vector<JumpT *> &Jumps) const {
    uint64_t CurAddr = 0;
    for (const ChainT *Chain : {First, Second})
      for (NodeT *Node : Chain->Nodes) {
        Node->EstimatedAddr = CurAddr;
        CurAddr += Node->Size;
      }

    double CurScore = 0;
    double NewScore = 0;
    for (const JumpT *Jump : Jumps) {
      uint64_t SrcAddr = Jump->Source->EstimatedAddr + Jump->Offset;
      uint64_t DstAddr = Jump->Target->EstimatedAddr;
      NewScore += distScore(SrcAddr, DstAddr, Jump->ExecutionCount);
      CurScore += distScore(0, TotalSize, Jump->ExecutionCount);
    }
    return NewScore - CurScore;
  }

  /// Merge chain From into chain Into, update the list of active chains,
  /// adjacency information, and the corresponding cached values.
  void mergeChains(ChainT *Into, ChainT *From, bool IntoFirst) {
    Into->Nodes.insert(IntoFirst ? Into->Nodes.end() : Into->Nodes.begin(),
                       From->Nodes.begin(), From->Nodes.end());
    Into->ExecutionCount += From->ExecutionCount;
    Into->Size += From->Size;
    Into->Id = Into->Nodes[0]->Index;
    for (NodeT *Node : Into->Nodes)
      Node->CurChain = Into;

    Into->mergeEdges(From);
    From->Nodes.clear();
    From->Edges.clear();
  }

  /// Concatenate all chains into the final order.
  std::vector<uint64_t> concatChains() {
    // Collect chains and calculate density stats for their sorting.
    std::vector<std::pair<double, const ChainT *>> SortedChains;
    for (const ChainT &Chain : AllChains) {
      if (Chain.Nodes.empty())
        continue;
      // Using doubles to avoid overflow of ExecutionCounts.
      double Size = 0;
      double ExecutionCount = 0;
      for (NodeT *Node : Chain.Nodes) {
        Size += static_cast<double>(Node->Size);
        ExecutionCount += static_cast<double>(Node->ExecutionCount);
      }
      SortedChains.push_back({ExecutionCount / Size, &Chain});
    }

    // Sort chains by density in the decreasing order, and break ties by chain
    // identifiers.
    std::sort(SortedChains.begin(), SortedChains.end(),
              [](const auto &L, const auto &R) {
                return std::make_tuple(-L.first, L.second->Id) <
                       std::make_tuple(-R.first, R.second->Id);
              });

    // Collect the nodes in the order specified by their chains.
    std::vector<uint64_t> Order;
    Order.reserve(NumNodes);
    for (const auto &[_, Chain] : SortedChains)
      for (NodeT *Node : Chain->Nodes)
        Order.push_back(Node->Index);
    return Order;
  }

  /// The number of nodes in the graph.
  const size_t NumNodes;

  /// All nodes (functions) in the graph.
  std::vector<NodeT> AllNodes;

  /// All jumps (function calls) between the nodes.
  std::vector<JumpT> AllJumps;

  /// All chains of nodes.
  std::vector<ChainT> AllChains;

  /// All edges between the chains.
  std::vector<ChainEdge> AllEdges;

  /// The total number of samples in the graph.
  uint64_t TotalSamples{0};

  /// The total size of the nodes in the graph.
  uint64_t TotalSize{0};
};
} // end of anonymous namespace

std::vector<uint64_t> codelayout::computeCacheDirectedLayout(
    ArrayRef<uint64_t> FuncSizes, ArrayRef<EdgeCount> CallCounts) {
  // Apply the reordering algorithm.
  CDSortImpl Alg(FuncSizes, CallCounts);
  Alg.mergeChainPairs();
  return Alg.concatChains();
}
