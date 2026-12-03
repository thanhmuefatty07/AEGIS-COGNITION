// @vitest-environment jsdom
import { createRef } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import App from "../src/App";
import { SearchOverlayModal } from "../src/components/SearchOverlayModal";

describe("SearchOverlayModal Escape handling and App focus restoration", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("handles Escape inside search input once without propagating to window listeners", () => {
    const onClose = vi.fn();
    const windowEscape = vi.fn();
    window.addEventListener("keydown", windowEscape);
    try {
      const inputRef = createRef<HTMLInputElement>();
      render(
        <SearchOverlayModal
          open
          query="zzzz-nonexistent"
          highlightIndex={0}
          workspace={null}
          conversation={null}
          conversations={[]}
          sourceSnapshot={null}
          conversationActionBusy={false}
          projectSwitcherBusy={false}
          settingsItems={[]}
          inputRef={inputRef}
          isUnstartedConversation={() => false}
          displaySessionTitle={(title) => title}
          formatTime={() => "now"}
          shortPath={(value) => value ?? ""}
          onQueryChange={() => {}}
          onHighlightChange={() => {}}
          onClose={onClose}
          onStartNewTask={() => {}}
          onChooseResult={() => {}}
          onJumpToTurn={() => {}}
        />,
      );

      const input = screen.getByRole("combobox", { name: "Search" });
      input.focus();
      fireEvent.keyDown(input, { key: "Escape" });

      expect(onClose).toHaveBeenCalledTimes(1);
      expect(windowEscape).not.toHaveBeenCalled();
    } finally {
      window.removeEventListener("keydown", windowEscape);
    }
  });

  it("restores focus to the Message composer after Ctrl+F -> zero-match -> Enter -> Escape even if blur resets activeElement to body", async () => {
    const rafQueue: FrameRequestCallback[] = [];
    vi.spyOn(window, "requestAnimationFrame").mockImplementation((cb) => {
      rafQueue.push(cb);
      return rafQueue.length;
    });
    vi.spyOn(window, "cancelAnimationFrame").mockImplementation(() => {});
    if (typeof window.matchMedia !== "function") {
      Object.defineProperty(window, "matchMedia", {
        writable: true,
        value: () => ({
          matches: false,
          media: "",
          onchange: null,
          addListener: () => {},
          removeListener: () => {},
          addEventListener: () => {},
          removeEventListener: () => {},
          dispatchEvent: () => false,
        }),
      });
    }
    vi.spyOn(HTMLElement.prototype, "getClientRects").mockImplementation(
      () => [{ width: 100, height: 24 } as DOMRect] as unknown as DOMRectList,
    );

    render(<App />);
    const composer = await screen.findByRole("textbox", { name: "Message" });
    act(() => {
      composer.focus();
    });
    expect(document.activeElement).toBe(composer);

    // Open Search overlay with Ctrl+F
    act(() => {
      fireEvent.keyDown(window, { key: "f", ctrlKey: true });
    });
    const searchDialog = await screen.findByRole("dialog", { name: "Search" });
    const searchInput = screen.getByRole("combobox", { name: "Search" });
    act(() => {
      searchInput.focus();
      fireEvent.change(searchInput, { target: { value: "zzzz-nonexistent-query-9999" } });
    });
    expect(screen.getByText("No matching results")).toBeTruthy();

    // Enter on zero-match keeps Search open
    act(() => {
      fireEvent.keyDown(searchInput, { key: "Enter" });
    });
    expect(searchDialog.isConnected).toBe(true);

    // Press Escape to close Search; simulate headless Chromium dropping focus to body before rAF
    act(() => {
      fireEvent.keyDown(searchInput, { key: "Escape" });
    });
    expect(screen.queryByRole("dialog", { name: "Search" })).toBeNull();
    expect(document.activeElement).toBe(composer);

    // Simulate Chromium resetting focus to body before the post-unmount rAF runs
    act(() => {
      (document.activeElement as HTMLElement | null)?.blur();
      while (rafQueue.length > 0) {
        const cb = rafQueue.shift();
        cb?.(16);
      }
    });
    expect(document.activeElement).toBe(composer);
  });
});
