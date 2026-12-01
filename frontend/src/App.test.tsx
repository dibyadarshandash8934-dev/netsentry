import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import App from "./App";

const alertRow = {
  id: "alert-1", detected_at: "2026-11-30T12:00:00Z", source_ip: "192.0.2.14",
  destination_ip: "198.51.100.8", destination_port: 22, protocol: "tcp",
  attack_type: "ssh_bruteforce", severity: "block", status: "open",
  attack_probability: 0.91, confidence: 0.91, decision_threshold: 0.4,
  action: "blocked", model_version: "test-model",
  evidence: { explanation_scope: "recorded detector evidence", feature_values: { count: 9 } },
};

function json(data: unknown) {
  return new Response(JSON.stringify(data), { status: 200, headers: { "Content-Type": "application/json" } });
}

describe("NetSentry dashboard", () => {
  beforeEach(() => {
    const storage = new Map<string, string>([["netsentry_token", "test-token"]]);
    vi.stubGlobal("localStorage", {
      getItem: (key: string) => storage.get(key) ?? null,
      setItem: (key: string, value: string) => storage.set(key, value),
      removeItem: (key: string) => storage.delete(key),
      clear: () => storage.clear(),
    });
    vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
    vi.stubGlobal("WebSocket", class {
      onopen: ((event: Event) => void) | null = null;
      onmessage: ((event: MessageEvent) => void) | null = null;
      onclose: ((event: CloseEvent) => void) | null = null;
      constructor(public url: string) {}
      send(_data: string) {}
      close() {}
    });
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/auth/login")) return json({ access_token: "issued-token", token_type: "bearer" });
      if (url.includes("/activity")) return json({ events: [{ id: 1, actor: "detector", event_type: "created", to_status: "open", created_at: alertRow.detected_at }], notes: [] });
      if (url.includes("/alerts")) return json([alertRow]);
      if (url.includes("/analytics/summary")) return json({ total: 1, by_severity: { block: 1 }, by_status: { open: 1 }, average_attack_probability: 0.91 });
      if (url.includes("/analytics/timeseries")) return json({ points: [{ timestamp: alertRow.detected_at, count: 1 }] });
      if (url.includes("/analytics/breakdown")) return json({ items: [{ key: "block", count: 1 }] });
      if (url.includes("/analytics/top-sources")) return json({ items: [{ source_ip: alertRow.source_ip, count: 1 }] });
      return json({});
    }));
  });
  afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

  it("shows an alert's investigation and explanation evidence", async () => {
    render(<App />);
    expect((await screen.findAllByText("ssh bruteforce")).length).toBeGreaterThan(0);
    expect(screen.getByText("Why it was flagged")).toBeTruthy();
    expect(screen.getByText("91.0%")).toBeTruthy();
    expect(screen.getByText((_, element) => element?.tagName === "PRE" && element.textContent?.includes("recorded detector evidence") === true)).toBeTruthy();
  });

  it("loads analytics and submits a status change", async () => {
    const fetchMock = vi.mocked(fetch);
    render(<App />);
    await screen.findAllByText("ssh bruteforce");
    fireEvent.click(screen.getByRole("button", { name: "Analytics" }));
    expect(await screen.findByText("Total alerts")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /192\.0\.2\.14/ }));
    expect((screen.getByLabelText("Source IP") as HTMLInputElement).value).toBe("192.0.2.14");
    fireEvent.click(screen.getByRole("button", { name: "Investigations" }));
    await screen.findAllByText("ssh bruteforce");
    const statuses = screen.getAllByLabelText("Status");
    fireEvent.change(statuses[1], { target: { value: "investigating" } });
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(expect.stringContaining("/status"), expect.objectContaining({ method: "PATCH" })));
  });

  it("signs an analyst in before loading protected pages", async () => {
    localStorage.removeItem("netsentry_token");
    render(<App />);
    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "test-analyst" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "test-password" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Threat queue")).toBeTruthy();
    expect(localStorage.getItem("netsentry_token")).toBe("issued-token");
  });
});
