(() => {
  if (window.__scamShieldLoaded) return;
  window.__scamShieldLoaded = true;

  const scannedSet = new Set();

  // 1. Core Scam Risk Scoring Engine
  function analyzeText(text) {
    const clean = text.trim();
    if (clean.length < 18 || clean.length > 1200) return null;

    const lower = clean.toLowerCase();
    let score = 0;
    const flags = [];

    const urgencyWords = ["urgent", "immediately", "suspended", "blocked", "within 24 hours", "today", "expire", "last warning", "action required"];
    if (urgencyWords.some(w => lower.includes(w))) {
      score += 25;
      flags.push("Creates artificial urgency or panic to force a quick click.");
    }

    const sensitiveWords = ["otp", "pin", "password", "cvv", "kyc", "pan card", "bank account", "verify your account", "aadhaar"];
    if (sensitiveWords.some(w => lower.includes(w))) {
      score += 30;
      flags.push("Asks for sensitive banking, KYC, or OTP credentials.");
    }

    const baitWords = ["congratulations", "lottery", "winner", "bonus", "earn rs", "part-time job", "free gift", "selected for", "work from home"];
    if (baitWords.some(w => lower.includes(w))) {
      score += 25;
      flags.push("Uses unrealistic cash rewards or job offers as bait.");
    }

    const linkPatterns = ["http://", "bit.ly", "tinyurl", "wa.me", ".xyz", ".top", "click here", "update-now", "verify-"];
    if (linkPatterns.some(w => lower.includes(w))) {
      score += 20;
      flags.push("Contains an unverified or shortened link.");
    }

    if (score < 25) return null; // Only pop up alerts for suspicious or high-risk messages
    return {
      score: Math.min(score, 98),
      flags,
      snippet: clean.slice(0, 110) + (clean.length > 110 ? "..." : "")
    };
  }

  function escapeHtml(str) {
    return str.replace(/[&<>"']/g, m => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[m]));
  }

  // 2. Floating UI Badge & Auto-Alert Card
  function createUI() {
    const badge = document.createElement("div");
    badge.id = "scamshield-badge";
    badge.innerHTML = `🛡️ ScamShield Auto-Guard <span style="opacity:0.8;font-weight:400;">• Scan Screen</span>`;
    Object.assign(badge.style, {
      position: "fixed",
      bottom: "16px",
      right: "16px",
      zIndex: "2147483647",
      background: "#0f172a",
      color: "#34d399",
      border: "1px solid #334155",
      padding: "8px 14px",
      borderRadius: "999px",
      fontFamily: "system-ui, sans-serif",
      fontSize: "12px",
      fontWeight: "600",
      cursor: "pointer",
      boxShadow: "0 8px 20px rgba(0,0,0,0.35)"
    });
    badge.title = "Click to manually scan visible messages on this page";
    badge.onclick = () => scanExistingMessages(true);
    document.body.appendChild(badge);
  }

  function showAlert(result, extractedText) {
    const existing = document.getElementById("scamshield-alert");
    if (existing) existing.remove();

    const isHigh = result.score >= 60;
    const accent = isHigh ? "#ef4444" : "#f59e0b";
    const title = isHigh ? "🚨 High Risk Scam Detected!" : "⚠️ Suspicious Message Detected";

    const card = document.createElement("div");
    card.id = "scamshield-alert";
    Object.assign(card.style, {
      position: "fixed",
      bottom: "60px",
      right: "16px",
      width: "340px",
      zIndex: "2147483647",
      background: "#0f172a",
      color: "#f8fafc",
      border: `2px solid ${accent}`,
      borderRadius: "14px",
      padding: "16px",
      fontFamily: "system-ui, sans-serif",
      boxShadow: "0 14px 32px rgba(0,0,0,0.5)"
    });

    card.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <strong style="color:${accent};font-size:14px;">${title}</strong>
        <span style="background:${accent};color:#fff;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;">
          Risk: ${result.score}%
        </span>
      </div>
      <div style="background:#1e293b;padding:8px 10px;border-radius:8px;font-size:12px;color:#cbd5e1;margin-bottom:10px;font-style:italic;">
        "${escapeHtml(result.snippet)}"
      </div>
      <ul style="margin:0 0 12px 16px;padding:0;font-size:12px;color:#e2e8f0;line-height:1.4;">
        ${result.flags.map(f => `<li style="margin-bottom:4px;">${escapeHtml(f)}</li>`).join("")}
      </ul>
      <div style="display:flex;justify-content:space-between;align-items:center;font-size:11px;color:#94a3b8;">
        <span>Auto-extracted from screen</span>
        <button id="scamshield-close" style="background:#334155;color:#fff;border:none;padding:5px 12px;border-radius:6px;cursor:pointer;font-weight:600;">
          Dismiss
        </button>
      </div>
    `;

    document.body.appendChild(card);
    document.getElementById("scamshield-close").onclick = () => card.remove();
  }

  // 3. Automatic DOM Extractor (Watches incoming messages in real time)
  function processNode(node) {
    if (!node || node.nodeType !== Node.ELEMENT_NODE) return;
    if (node.id === "scamshield-alert" || node.id === "scamshield-badge") return;

    // Target WhatsApp Web, Gmail, Google Messages, and newly added message blocks
    const candidates = node.matches?.("span.selectable-text, .a3s, mws-text-message-part, p, div")
      ? [node, ...node.querySelectorAll("span.selectable-text, .a3s, mws-text-message-part, p")]
      : [...node.querySelectorAll("span.selectable-text, .a3s, mws-text-message-part, p")];

    for (const el of candidates) {
      const text = (el.innerText || "").trim();
      if (!text || scannedSet.has(text)) continue;

      const result = analyzeText(text);
      if (result) {
        scannedSet.add(text);
        showAlert(result, text);
        break;
      }
    }
  }

  function scanExistingMessages(forceReset = false) {
    if (forceReset) scannedSet.clear();
    const selectors = "span.selectable-text, .a3s, mws-text-message-part, p, li";
    document.querySelectorAll(selectors).forEach(el => {
      const text = (el.innerText || "").trim();
      if (!text || scannedSet.has(text)) return;
      const result = analyzeText(text);
      if (result) {
        scannedSet.add(text);
        showAlert(result, text);
      }
    });
  }

  // Start watching the page automatically
  createUI();
  setTimeout(() => scanExistingMessages(false), 1500);

  const observer = new MutationObserver(mutations => {
    for (const mutation of mutations) {
      for (const added of mutation.addedNodes) {
        processNode(added);
      }
    }
  });

  observer.observe(document.body, { childList: true, subtree: true });
})();