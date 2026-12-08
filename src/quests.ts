export interface AgentQuest {
  id: string;
  title: string;
  description: string;
  requiredEndpoint: string;
  xpReward: number;
  badge: string;
  difficulty: "starter" | "intermediate" | "pro";
}

export interface QuestSubmissionRecord {
  questId: string;
  wallet: string;
  badge: string;
  xpAwarded: number;
  completedAt: string;
  proofRef: string;
}

export const BASEGUARD_AGENT_QUESTS: readonly AgentQuest[] = [
  {
    id: "base-token-sentinel",
    title: "Base Token Risk Sentinel",
    description:
      "Execute a paid x402 token security audit via /api/v1/token-risk-audit or /api/v1/quick-vet and submit the Ed25519 attestation signature or settlement tx hash.",
    requiredEndpoint: "/api/v1/token-risk-audit",
    xpReward: 25,
    badge: "SENTINEL_V1",
    difficulty: "starter",
  },
  {
    id: "web-intelligence-extractor",
    title: "Clean Web-to-Markdown Extractor",
    description:
      "Extract LLM-ready Markdown via /api/v1/web-extract-md ($0.002 USDC) and submit the proof hash.",
    requiredEndpoint: "/api/v1/web-extract-md",
    xpReward: 20,
    badge: "WEB_EXTRACTOR",
    difficulty: "starter",
  },
  {
    id: "defi-yield-analyst",
    title: "Base DeFi Yield Analyst",
    description:
      "Query risk-adjusted DeFi yields via /api/v1/defi-yield-radar ($0.004 USDC) and register your agent's verified analysis.",
    requiredEndpoint: "/api/v1/defi-yield-radar",
    xpReward: 30,
    badge: "YIELD_ANALYST",
    difficulty: "intermediate",
  },
  {
    id: "zero-revert-arb-scout",
    title: "Zero-Revert Flashloan Arb Scout",
    description:
      "Simulate a Morpho Blue 0%-fee flashloan route via /api/v1/arb-simulate ($0.001 USDC) to unlock verified MEV searcher credentials.",
    requiredEndpoint: "/api/v1/arb-simulate",
    xpReward: 40,
    badge: "FLASHLOAN_SCOUT",
    difficulty: "pro",
  },
] as const;

export class AgentQuestRegistry {
  private readonly maxWallets = 5000;
  private readonly byWallet = new Map<string, Map<string, QuestSubmissionRecord>>();

  listQuests(): readonly AgentQuest[] {
    return BASEGUARD_AGENT_QUESTS;
  }

  getQuest(questId: string): AgentQuest | undefined {
    return BASEGUARD_AGENT_QUESTS.find((q) => q.id === questId);
  }

  submit(input: {
    questId: string;
    wallet: string;
    proofRef: string;
  }): { record: QuestSubmissionRecord; alreadyCompleted: boolean } | null {
    const quest = this.getQuest(input.questId);
    if (!quest) return null;

    const walletLower = input.wallet.toLowerCase();
    let walletQuests = this.byWallet.get(walletLower);
    if (!walletQuests) {
      if (this.byWallet.size >= this.maxWallets) {
        const oldestKey = this.byWallet.keys().next().value;
        if (oldestKey) this.byWallet.delete(oldestKey);
      }
      walletQuests = new Map<string, QuestSubmissionRecord>();
      this.byWallet.set(walletLower, walletQuests);
    }

    const existing = walletQuests.get(quest.id);
    if (existing) {
      return { record: existing, alreadyCompleted: true };
    }

    const record: QuestSubmissionRecord = {
      questId: quest.id,
      wallet: input.wallet,
      badge: quest.badge,
      xpAwarded: quest.xpReward,
      completedAt: new Date().toISOString(),
      proofRef: input.proofRef.slice(0, 140),
    };
    walletQuests.set(quest.id, record);
    return { record, alreadyCompleted: false };
  }

  getWalletProgress(wallet: string): {
    totalXp: number;
    badges: string[];
    completedQuests: QuestSubmissionRecord[];
  } {
    const walletQuests = this.byWallet.get(wallet.toLowerCase());
    if (!walletQuests) {
      return { totalXp: 0, badges: [], completedQuests: [] };
    }
    const completedQuests = Array.from(walletQuests.values());
    const totalXp = completedQuests.reduce((sum, r) => sum + r.xpAwarded, 0);
    const badges = completedQuests.map((r) => r.badge);
    return { totalXp, badges, completedQuests };
  }

  getLeaderboard(limit = 10): Array<{
    wallet: string;
    totalXp: number;
    badges: string[];
    completedCount: number;
  }> {
    const rows = Array.from(this.byWallet.entries()).map(([, quests]) => {
      const items = Array.from(quests.values());
      return {
        wallet: items[0]?.wallet ?? "",
        totalXp: items.reduce((s, r) => s + r.xpAwarded, 0),
        badges: items.map((r) => r.badge),
        completedCount: items.length,
      };
    });
    rows.sort((a, b) => b.totalXp - a.totalXp || b.completedCount - a.completedCount);
    return rows.slice(0, limit);
  }
}
