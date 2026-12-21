import axios, { type AxiosError, type InternalAxiosRequestConfig } from "axios";
import { clearTokens, getAccessToken, setAccessToken } from "@/lib/auth/token-store";
import type { TokenResponse } from "@/types/api";

declare module "axios" {
  interface AxiosRequestConfig {
    _retry?: boolean;
  }
}

export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000/api/v1";

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 20_000,
  withCredentials: true,
  headers: {
    "Content-Type": "application/json",
  },
});

apiClient.interceptors.request.use((config) => {
  const accessToken = getAccessToken();
  if (accessToken) {
    config.headers.Authorization = `Bearer ${accessToken}`;
  }
  return config;
});

function isAuthEndpoint(config: InternalAxiosRequestConfig): boolean {
  const url = config.url ?? "";
  return url.includes("/auth/refresh") || url.includes("/auth/login") || url.includes("/auth/register");
}

apiClient.interceptors.response.use(
  (response) => response,
  async (error: AxiosError) => {
    const originalRequest = error.config;

    if (
      error.response?.status === 401 &&
      originalRequest &&
      !originalRequest._retry &&
      !isAuthEndpoint(originalRequest)
    ) {
      originalRequest._retry = true;
      try {
        // Refresh token lives in an httpOnly cookie; the browser sends it automatically.
        const { data } = await apiClient.post<TokenResponse>("/auth/refresh");
        setAccessToken(data.access_token);
        originalRequest.headers.Authorization = `Bearer ${data.access_token}`;
        return await apiClient.request(originalRequest);
      } catch {
        clearTokens();
        window.dispatchEvent(new Event("blacktrace:session-expired"));
      }
    }

    return Promise.reject(error);
  },
);

export async function downloadAuthenticatedFile(path: string, filename: string): Promise<void> {
  const response = await apiClient.get<Blob>(path, { responseType: "blob" });
  const url = URL.createObjectURL(response.data);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export function apiErrorMessage(error: unknown, fallback = "Request failed."): string {
  if (axios.isAxiosError(error)) {
    const data = error.response?.data as { detail?: unknown } | undefined;
    const detail = data?.detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {
      return detail
        .map((item) => (typeof item === "object" && item && "msg" in item ? String((item as { msg: unknown }).msg) : String(item)))
        .join("; ");
    }
    if (error.response?.status === 429) return "Rate limit reached. Wait a moment and retry.";
    if (error.response?.status === 403) return "You do not have permission for this action.";
    if (!error.response) return "API is unreachable. Check that the backend is running.";
  }
  return fallback;
}
