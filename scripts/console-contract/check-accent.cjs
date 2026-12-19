// The same :root override must survive automatic and explicit theme selection.
const { chromium } = require("playwright");

async function check(url, expected) {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage();
    await page.goto(url, { waitUntil: "load", timeout: 15000 });
    for (const [mode, colorScheme] of [
      ["auto", "light"], ["auto", "dark"], ["light", "dark"], ["dark", "light"],
    ]) {
      await page.emulateMedia({ colorScheme });
      const actual = await page.evaluate((mode) => {
        const root = document.documentElement;
        if (mode === "auto") root.removeAttribute("data-brand-mode");
        else root.setAttribute("data-brand-mode", mode);
        return getComputedStyle(root).getPropertyValue("--brand-accent").trim().toLowerCase();
      }, mode);
      if (actual !== expected.toLowerCase()) {
        throw new Error("computed --brand-accent in " + mode + " mode on " + colorScheme +
          " system was " + JSON.stringify(actual) + ", expected " + expected);
      }
    }
  } finally {
    await browser.close();
  }
}

check(process.argv[2], process.argv[3]).catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
