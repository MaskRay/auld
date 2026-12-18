//===- CodeLayout.cpp - cdsort from llvm's Utils/CodeLayout.cpp -----------===//

// The Cache-Directed Sort of a call graph and the types it uses. The
// arithmetic is LLVM's, expression by expression: the order must be the same.

#include "Support/CodeLayout.h"
#include <array>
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

/// A type of merging two chains, X and Y: CDSort concatenates them without
/// splitting X, in the order the type names.
enum class MergeTypeT { X_Y, Y_X };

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
  // The cached gain of merging the pair of chains, and its merge type.
  double Gain = -1.0;
  MergeTypeT MergeType = MergeTypeT::X_Y;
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

/// The nodes of X and Y in the order of the merge type.
static std::array<const std::vector<NodeT *> *, 2>
mergeNodes(const std::vector<NodeT *> &X, const std::vector<NodeT *> &Y,
           MergeTypeT MergeType) {
  if (MergeType == MergeTypeT::X_Y)
    return {&X, &Y};
  return {&Y, &X};
}

/// The implementation of the Cache-Directed Sort (CDSort) algorithm for
/// ordering functions represented by a call graph.
struct CDSortImpl {
  CDSortImpl(ArrayRef<uint64_t> NodeSizes, ArrayRef<uint64_t> NodeCounts,
             ArrayRef<EdgeCount> EdgeCounts, ArrayRef<uint64_t> EdgeOffsets)
      : NumNodes(NodeSizes.size()) {
    // Initialize nodes.
    AllNodes.reserve(NumNodes);
    for (uint64_t Node = 0; Node < NumNodes; Node++) {
      uint64_t Size = std::max<uint64_t>(NodeSizes[Node], 1ULL);
      uint64_t ExecutionCount = NodeCounts[Node];
      AllNodes.push_back({Node, Size, ExecutionCount});
      TotalSamples += ExecutionCount;
      if (ExecutionCount > 0)
        TotalSize += Size;
    }

    // Initialize jumps between the nodes.
    AllJumps.reserve(EdgeCounts.size());
    for (size_t I = 0; I < EdgeCounts.size(); I++) {
      auto [Pred, Succ, Count] = EdgeCounts[I];
      // Ignore recursive calls.
      if (Pred == Succ)
        continue;

      if (Count > 0) {
        NodeT &PredNode = AllNodes[Pred];
        NodeT &SuccNode = AllNodes[Succ];
        AllJumps.push_back({&PredNode, &SuccNode, Count, EdgeOffsets[I]});
        SuccNode.InJumps.push_back(&AllJumps.back());
        PredNode.OutJumps.push_back(&AllJumps.back());
        // Adjust execution counts.
        PredNode.ExecutionCount = std::max(PredNode.ExecutionCount, Count);
        SuccNode.ExecutionCount = std::max(SuccNode.ExecutionCount, Count);
      }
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
      mergeChains(BestSrcChain, BestDstChain, BestEdge->MergeType);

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
    double Gain = -1.0;
    MergeTypeT Type = MergeTypeT::X_Y;
    for (MergeTypeT MergeType : {MergeTypeT::X_Y, MergeTypeT::Y_X}) {
      double NewGain =
          computeMergeGain(SrcChain, DstChain, Edge->Jumps, MergeType);

      // When forward and backward gains are the same, prioritize merging that
      // preserves the original order of the functions in the binary.
      if (std::abs(Gain - NewGain) < EPS) {
        if ((MergeType == MergeTypeT::X_Y && SrcChain->Id < DstChain->Id) ||
            (MergeType == MergeTypeT::Y_X && SrcChain->Id > DstChain->Id)) {
          Gain = NewGain;
          Type = MergeType;
        }
      } else if (NewGain > Gain + EPS) {
        Gain = NewGain;
        Type = MergeType;
      }
    }
    Edge->Gain = Gain;
    Edge->MergeType = Type;
  }

  /// The score gain of merging two chains with a given type; the chains are
  /// not modified.
  double computeMergeGain(ChainT *ChainPred, ChainT *ChainSucc,
                          const std::vector<JumpT *> &Jumps,
                          MergeTypeT MergeType) {
    // This doesn't depend on the ordering of the nodes
    double FreqGain = freqBasedLocalityGain(ChainPred, ChainSucc);
    double DistGain = distBasedLocalityGain(
        mergeNodes(ChainPred->Nodes, ChainSucc->Nodes, MergeType), Jumps);

    double GainScore = DistGain + FrequencyScale * FreqGain;
    // Scale the result to increase the importance of merging short chains.
    if (GainScore >= 0.0)
      GainScore /= std::min(ChainPred->Size, ChainSucc->Size);
    return GainScore;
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
  double
  distBasedLocalityGain(std::array<const std::vector<NodeT *> *, 2> Nodes,
                        const std::vector<JumpT *> &Jumps) const {
    uint64_t CurAddr = 0;
    for (const std::vector<NodeT *> *Part : Nodes)
      for (NodeT *Node : *Part) {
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
  void mergeChains(ChainT *Into, ChainT *From, MergeTypeT MergeType) {
    std::vector<NodeT *> Nodes;
    for (const std::vector<NodeT *> *Part :
         mergeNodes(Into->Nodes, From->Nodes, MergeType))
      Nodes.insert(Nodes.end(), Part->begin(), Part->end());
    Into->Nodes = std::move(Nodes);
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
    std::vector<const ChainT *> SortedChains;
    // By the chain's position in AllChains.
    std::vector<double> ChainDensity(AllChains.size());
    for (ChainT &Chain : AllChains) {
      if (!Chain.Nodes.empty()) {
        SortedChains.push_back(&Chain);
        // Using doubles to avoid overflow of ExecutionCounts.
        double Size = 0;
        double ExecutionCount = 0;
        for (NodeT *Node : Chain.Nodes) {
          Size += static_cast<double>(Node->Size);
          ExecutionCount += static_cast<double>(Node->ExecutionCount);
        }
        ChainDensity[&Chain - AllChains.data()] = ExecutionCount / Size;
      }
    }

    // Sort chains by density in the decreasing order.
    std::sort(SortedChains.begin(), SortedChains.end(),
              [&](const ChainT *L, const ChainT *R) {
                const double DL = ChainDensity[L - AllChains.data()];
                const double DR = ChainDensity[R - AllChains.data()];
                // Compare by density and break ties by chain identifiers.
                return std::make_tuple(-DL, L->Id) <
                       std::make_tuple(-DR, R->Id);
              });

    // Collect the nodes in the order specified by their chains.
    std::vector<uint64_t> Order;
    Order.reserve(NumNodes);
    for (const ChainT *Chain : SortedChains)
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
    ArrayRef<uint64_t> FuncSizes, ArrayRef<uint64_t> FuncCounts,
    ArrayRef<EdgeCount> CallCounts, ArrayRef<uint64_t> CallOffsets) {
  // Apply the reordering algorithm.
  CDSortImpl Alg(FuncSizes, FuncCounts, CallCounts, CallOffsets);
  Alg.mergeChainPairs();
  return Alg.concatChains();
}
