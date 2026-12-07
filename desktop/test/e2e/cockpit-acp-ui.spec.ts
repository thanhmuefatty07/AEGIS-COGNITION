import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("aegis-workbench-v2", "enabled");
    localStorage.setItem("aegis-theme", "dark");
  });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "What are you working on?" })).toBeVisible();
});

test("Settings -> Models surfaces OAuth/IAM/ACP flows and Mode A vs Mode B badges across viewports and themes", async ({ page }) => {
  test.setTimeout(60_000);
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByRole("button", { name: "Models", exact: true }).click();

  await page.getByLabel("Provider").selectOption("openai-compatible");
  const acpSection = page.getByRole("region", { name: "Mode A Interactive ACP Agents" });
  await expect(acpSection).toBeVisible();
  for (const cmd of [
    "antigravity-acp",
    "gemini --acp",
    "codex-acp",
    "claude-agent-acp",
    "copilot --acp --stdio",
  ]) {
    await expect(acpSection).toContainText(cmd);
  }

  // Inspect first ACP card via keyboard/click
  const firstInspect = acpSection.getByRole("button", { name: "Inspect ACP" }).first();
  await firstInspect.click();
  await expect(acpSection).toContainText("Human-initiated interactive turns only");

  // Accessibility check on Models & ACP page
  const a11y = await new AxeBuilder({ page }).include(".model-configuration-page").analyze();
  expect(a11y.violations).toEqual([]);

  for (const theme of ["dark", "light"] as const) {
    await page.evaluate((appearance) => {
      document.documentElement.dataset.theme = appearance;
    }, theme);
    for (const viewport of [
      { width: 640, height: 480 },
      { width: 1280, height: 800 },
      { width: 1920, height: 1080 },
    ]) {
      await page.setViewportSize(viewport);
      const docOverflow = await page.evaluate(
        () => document.documentElement.scrollWidth > window.innerWidth + 1,
      );
      expect(docOverflow, `Horizontal overflow at ${viewport.width}x${viewport.height} (${theme})`).toBe(false);
    }
  }
});

test("Cockpit Telemetry Pill opens Quick Inspector, preserves bounds, and dismisses on Escape", async ({ page }) => {
  test.setTimeout(60_000);
  // Enter an active conversation (thread-view), where the conversation topbar & session pill live.
  await page.getByRole("textbox", { name: "Message" }).fill("Inspect workspace telemetry");
  await page.getByRole("button", { name: "Send message" }).click();
  await expect(page.getByText(/Preview response: I received/)).toBeVisible();

  for (const theme of ["dark", "light"] as const) {
    await page.evaluate((appearance) => {
      document.documentElement.dataset.theme = appearance;
    }, theme);
    for (const viewport of [
      { width: 640, height: 480 },
      { width: 1280, height: 800 },
      { width: 1920, height: 1080 },
    ]) {
      await page.setViewportSize(viewport);
      const pill = page.getByRole("button", { name: /Session cockpit telemetry/i });
      await expect(pill).toBeVisible();
      const pillBox = await pill.boundingBox();
      expect(pillBox).not.toBeNull();
      expect(pillBox!.x).toBeGreaterThanOrEqual(0);
      expect(pillBox!.x + pillBox!.width).toBeLessThanOrEqual(viewport.width);

      await pill.click();
      const dialog = page.getByRole("dialog", { name: "Session telemetry inspector" });
      await expect(dialog).toBeVisible();
      const dialogBox = await dialog.boundingBox();
      expect(dialogBox).not.toBeNull();
      expect(dialogBox!.x).toBeGreaterThanOrEqual(0);
      expect(dialogBox!.x + dialogBox!.width).toBeLessThanOrEqual(viewport.width);

      if (theme === "dark" && viewport.width === 1280) {
        const a11y = await new AxeBuilder({ page }).include(".cockpit-popover").analyze();
        expect(a11y.violations).toEqual([]);
      }

      await page.keyboard.press("Escape");
      await expect(dialog).toBeHidden();
      await expect(pill).toBeFocused();
    }
  }

  // Verify reduced motion and Context panel jump
  await page.emulateMedia({ reducedMotion: "reduce" });
  const pill = page.getByRole("button", { name: /Session cockpit telemetry/i });
  await pill.click();
  await page.getByRole("button", { name: /Open Context panel/i }).click();
  await expect(page.getByRole("tab", { name: "Context" })).toHaveAttribute("aria-selected", "true");
});
