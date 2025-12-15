// MOCK IMPLEMENTATION - For PoC only
// TODO: Replace with actual distributed storage (e.g., Zuplo KV, Redis, DynamoDB)

interface SessionData {
  tokenHash: string;
  sessionId: string;
  timestamp: number;
  blacklisted: boolean;
}

class MockSessionStorage {
  private storage: Map<string, SessionData> = new Map();

  async storeSession(sessionId: string, tokenHash: string): Promise<void> {
    this.storage.set(sessionId, {
      tokenHash,
      sessionId,
      timestamp: Date.now(),
      blacklisted: false,
    });
  }

  async getSession(sessionId: string): Promise<SessionData | null> {
    return this.storage.get(sessionId) || null;
  }

  async isBlacklisted(sessionId: string): Promise<boolean> {
    const session = this.storage.get(sessionId);
    return session?.blacklisted || false;
  }

  async blacklistSession(sessionId: string): Promise<void> {
    const session = this.storage.get(sessionId);
    if (session) {
      session.blacklisted = true;
      this.storage.set(sessionId, session);
    }
  }

  async validateTokenSessionMapping(sessionId: string, tokenHash: string): Promise<boolean> {
    const session = this.storage.get(sessionId);
    if (!session) {
      return false;
    }
    return session.tokenHash === tokenHash && !session.blacklisted;
  }
}

export const sessionStorage = new MockSessionStorage();

export async function createSimpleHash(input: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(input);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, "0")).join("");
}
