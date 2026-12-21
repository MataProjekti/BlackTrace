import { create } from "zustand";
import { apiClient } from "@/lib/api/client";
import { clearTokens, getAccessToken, setAccessToken } from "@/lib/auth/token-store";
import type { LoginResult, Me } from "@/types/api";

interface AuthState {
  accessToken: string | null;
  user: Me | null;
  status: "loading" | "authenticated" | "anonymous";
  mfaChallenge: string | null;
  bootstrap: () => Promise<void>;
  login: (email: string, password: string) => Promise<"ok" | "mfa">;
  completeMfa: (code: string) => Promise<void>;
  register: (input: { email: string; password: string; full_name: string; organization_name: string; organization_description?: string }) => Promise<void>;
  logout: () => Promise<void>;
  applyAccessToken: (token: string) => Promise<void>;
  refreshMe: () => Promise<void>;
  clearMfa: () => void;
  hasPermission: (permission: string) => boolean;
}

export const useAuth = create<AuthState>((set, get) => ({
  accessToken: getAccessToken(),
  user: null,
  status: "loading",
  mfaChallenge: null,

  bootstrap: async () => {
    const token = getAccessToken();
    if (!token) {
      set({ status: "anonymous", user: null, accessToken: null });
      return;
    }
    try {
      const { data } = await apiClient.get<Me>("/auth/me");
      set({ user: data, status: "authenticated", accessToken: token });
    } catch {
      clearTokens();
      set({ status: "anonymous", user: null, accessToken: null });
    }
  },

  login: async (email, password) => {
    const { data } = await apiClient.post<LoginResult>("/auth/login", { email, password });
    if ("mfa_required" in data && data.mfa_required) {
      set({ mfaChallenge: data.challenge_token });
      return "mfa";
    }
    const token = (data as { access_token: string }).access_token;
    setAccessToken(token);
    set({ accessToken: token, mfaChallenge: null });
    const me = await apiClient.get<Me>("/auth/me");
    set({ user: me.data, status: "authenticated" });
    return "ok";
  },

  completeMfa: async (code) => {
    const challenge = get().mfaChallenge;
    if (!challenge) throw new Error("No MFA challenge in progress.");
    const { data } = await apiClient.post<{ access_token: string }>("/auth/mfa/login", {
      challenge_token: challenge,
      code,
    });
    setAccessToken(data.access_token);
    set({ accessToken: data.access_token });
    const me = await apiClient.get<Me>("/auth/me");
    set({ user: me.data, status: "authenticated", mfaChallenge: null });
  },

  register: async (input) => {
    const { data } = await apiClient.post<{ access_token: string }>("/auth/register", input);
    setAccessToken(data.access_token);
    set({ accessToken: data.access_token });
    const me = await apiClient.get<Me>("/auth/me");
    set({ user: me.data, status: "authenticated" });
  },

  logout: async () => {
    try {
      await apiClient.post("/auth/logout");
    } catch {
      // Logout stays idempotent even if the API call fails.
    }
    clearTokens();
    set({ accessToken: null, user: null, status: "anonymous", mfaChallenge: null });
  },

  applyAccessToken: async (token) => {
    setAccessToken(token);
    set({ accessToken: token });
    const me = await apiClient.get<Me>("/auth/me");
    set({ user: me.data, status: "authenticated", mfaChallenge: null });
  },

  refreshMe: async () => {
    const me = await apiClient.get<Me>("/auth/me");
    set({ user: me.data, status: "authenticated" });
  },

  clearMfa: () => set({ mfaChallenge: null }),

  hasPermission: (permission) => {
    const user = get().user;
    return Boolean(user?.permissions.includes(permission));
  },
}));
