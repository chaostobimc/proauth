/**
 * Twitch Threat Hub Sentinel Content Script
 * Highly optimized MutationObserver and event interceptors for high-frame-rate Twitch Chat.
 */

let backendHost = "localhost:8000";
let socket = null;
const pendingMessages = new Map(); // Store chat-line element references by username + snippet or Twitch UUID to match incoming alerts

// Load user-defined backend IP if saved via chrome storage (allows decentral Pi 5 IPs like 192.168.x.x)
if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
    chrome.storage.local.get(["backend_ip"], (result) => {
        if (result && result.backend_ip) {
            backendHost = result.backend_ip;
            initWebSocket();
        } else {
            initWebSocket();
        }
    });
} else {
    initWebSocket();
}

/**
 * WebSocket Connection & Management (with exponential backup reconnect)
 */
let reconnectDelay = 2000;
function initWebSocket() {
    const wsUrl = `ws://${backendHost}/ws`;
    console.log(`[Threat Hub] Connecting to Raspberry Pi 5 backend at: ${wsUrl}`);
    
    socket = new WebSocket(wsUrl);

    socket.onopen = () => {
        console.log("[Threat Hub] Connected to Sentinel Security Core.");
        reconnectDelay = 2000; // Reset backoff
    };

    socket.onmessage = (event) => {
        try {
            const data = JSON.parse(event.data);
            if (data.type === "threat_alert") {
                applyThreatMarkings(data);
            }
        } catch (e) {
            console.error("[Threat Hub] Error reading WebSocket payload:", e);
        }
    };

    socket.onclose = () => {
        console.warn(`[Threat Hub] Connection lost. Attempting reconnect in ${reconnectDelay / 1000}s...`);
        setTimeout(initWebSocket, reconnectDelay);
        reconnectDelay = Math.min(reconnectDelay * 1.5, 30000); // Exponential backoff capped at 30s
    };

    socket.onerror = (err) => {
        console.error("[Threat Hub] Connection error:", err);
    };
}

/**
 * Helper to compute deterministic hash for numeric user IDs when standard twitch scrapers lack numeric attributes
 */
function getDeterministicId(username) {
    let hash = 0;
    for (let i = 0; i < username.length; i++) {
        hash = username.charCodeAt(i) + ((hash << 5) - hash);
    }
    return Math.abs(hash).toString();
}

/**
 * Capture new chat lines in Twitch Chat using a high-performance MutationObserver
 */
const observer = new MutationObserver((mutations) => {
    for (const mutation of mutations) {
        for (const node of mutation.addedNodes) {
            if (node.nodeType === Node.ELEMENT_NODE) {
                // Support multiple standard Twitch Chat selectors to survive layout changes
                if (node.classList.contains("chat-line__message") || 
                    node.getAttribute("data-a-target") === "chat-line-message" ||
                    node.querySelector(".chat-line__username")) {
                    processChatLine(node);
                }
            }
        }
    }
});

// Start observing the document for Twitch Chat container
function startObserving() {
    // Twitch chat area matches these containers
    const chatContainer = document.querySelector(".chat-scrollable-area__content") || 
                          document.querySelector(".chat-room") || 
                          document.body;
    
    if (chatContainer) {
        console.log("[Threat Hub] Twitch Chat container matched. Initiating threat observer.");
        observer.observe(chatContainer, { childList: true, subtree: true });
    } else {
        // Retry shortly if Twitch content is loading slowly
        setTimeout(startObserving, 2000);
    }
}
startObserving();

/**
 * Process a single newly injected chat line element
 */
function processChatLine(element) {
    try {
        // Extract Username
        const usernameEl = element.querySelector(".chat-author__display-name") || 
                           element.querySelector("[data-a-target='chat-message-username']") ||
                           element.querySelector(".chat-line__username") ||
                           element.querySelector("[data-a-target='chat-user-card-link']");
        if (!usernameEl) return;
        
        const rawUsername = usernameEl.innerText.trim();
        const username = rawUsername.toLowerCase().replace(/[^a-z0-9_]/gi, ''); // Normalize name

        // Extract Message Body
        const messageBodyEl = element.querySelector(".chat-line__message--body") || 
                             element.querySelector("[data-a-target='chat-message-text']") ||
                             element.querySelector(".chat-line__message-container") ||
                             element.querySelector(".chat-line__body");
        if (!messageBodyEl) return;
        
        const messageText = messageBodyEl.innerText.trim();
        const messageId = element.getAttribute("data-id") || Math.random().toString(36).substring(7);

        // Fetch Twitch ID if appended inside attributes, fallback to hashed name
        const twitchId = usernameEl.getAttribute("data-user-id") || 
                         element.getAttribute("data-user-id") || 
                         getDeterministicId(username);

        // Save element mapping for threat updates callback
        const mappingKey = `${username}:${messageText.substring(0, 15)}`;
        pendingMessages.set(mappingKey, element);
        
        // Prune memory leaks after 30 seconds
        setTimeout(() => {
            pendingMessages.delete(mappingKey);
        }, 30000);

        // Scan message for links to attach hover inspect events instantly
        attachLinkInspectors(messageBodyEl);

        // Send chat telemetry to Pi backend via active intercept socket
        if (socket && socket.readyState === WebSocket.OPEN) {
            socket.send(JSON.stringify({
                type: "chat_message",
                twitch_id: twitchId,
                username: username,
                message_text: messageText,
                message_id: messageId
            }));
        }
    } catch (err) {
        console.error("[Threat Hub] Failed parsing chat-line element:", err);
    }
}

/**
 * Apply styling, badges and shields (blur logic) received from the Pi 5 Threat Intel Core
 */
function applyThreatMarkings(data) {
    const username = data.username.toLowerCase();
    const msgText = data.message_text;
    const mappingKey = `${username}:${msgText.substring(0, 15)}`;
    
    // Fetch element from pending map
    const element = pendingMessages.get(mappingKey);
    if (!element) return;

    const risk = data.risk_score || 0;
    const isFlagged = !!data.flagged_reason;

    // Apply color highlighting
    if (isFlagged) {
        if (risk >= 75) {
            element.classList.add("flagged-danger-msg");
        } else if (risk >= 40) {
            element.classList.add("flagged-warning-msg");
        }
        
        // Inject threat badge next to the author's name
        const authorContainer = element.querySelector(".chat-line__username-container") || 
                                element.querySelector(".chat-line__message-container") || 
                                element;
        
        // Ensure we don't inject multiple times
        if (!element.querySelector(".threat-badge")) {
            const badge = document.createElement("span");
            badge.className = `threat-badge ${risk >= 75 ? 'threat-badge-high' : risk >= 40 ? 'threat-badge-med' : 'threat-badge-low'}`;
            badge.innerText = `RISK ${risk}%`;
            badge.title = `Klassifizierung: ${data.flagged_reason}`;
            
            authorContainer.prepend(badge);
        }

        // Apply Blur Shield for sensitive content leaks or high-toxicity insults
        if (risk >= 80 || (data.flagged_reason && data.flagged_reason.toLowerCase().includes("doxxing"))) {
            const messageBodyEl = element.querySelector(".chat-line__message--body") || 
                                 element.querySelector("[data-a-target='chat-message-text']") ||
                                 element.querySelector(".chat-line__message-container") ||
                                 element.querySelector(".chat-line__body");
                                 
            if (messageBodyEl && !messageBodyEl.classList.contains("threat-blur")) {
                messageBodyEl.classList.add("threat-blur");
                messageBodyEl.title = "Threat Shield: Hovern zum Entschlüsseln";
            }
        }
    }
}

/**
 * Hover Link Preview Tooltip Generator
 */
function attachLinkInspectors(container) {
    const links = container.querySelectorAll("a");
    links.forEach(link => {
        // Prevent duplicate setups
        if (link.getAttribute("th-hooked") === "true") return;
        link.setAttribute("th-hooked", "true");

        let tooltipEl = null;

        link.addEventListener("mouseenter", async (e) => {
            const originalUrl = link.href;
            
            // Create Floating Card Tooltip DOM Element
            tooltipEl = document.createElement("div");
            tooltipEl.className = "unshorten-tooltip-card";
            tooltipEl.innerHTML = `
                <div class="unshorten-tooltip-title">Security Inspector</div>
                <div style="font-weight: bold; margin-bottom: 2px;">Resolving Target...</div>
                <div style="color: #64748b; font-size: 10px; word-break: break-all;">${originalUrl}</div>
            `;
            
            // Position tooltip card above link
            const rect = link.getBoundingClientRect();
            tooltipEl.style.left = `${rect.left + window.scrollX}px`;
            tooltipEl.style.top = `${rect.top + window.scrollY - 70}px`;
            document.body.appendChild(tooltipEl);
            
            // Trigger fade-in transition
            setTimeout(() => tooltipEl.classList.add("visible"), 10);

            try {
                // Request inspect results from Pi REST API
                const response = await fetch(`http://${backendHost}/api/check-link`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ url: originalUrl })
                });

                if (response.ok) {
                    const data = await response.json();
                    
                    // Render inspected safety results inside card
                    const safeClass = data.is_safe ? 'color: #10b981; font-weight: bold;' : 'color: #ef4444; font-weight: 900;';
                    const safeLabel = data.is_safe ? '✓ SICHER (Safe)' : '🚨 UNSICHER (Phishing/Malware)';
                    
                    tooltipEl.innerHTML = `
                        <div class="unshorten-tooltip-title">Security Inspector</div>
                        <div style="margin-bottom: 4px; ${safeClass}">${safeLabel}</div>
                        <div style="font-weight: 600; font-size: 10px; color: #94a3b8; word-break: break-all;">Ziel-URL:</div>
                        <div style="font-family: monospace; font-size: 10px; word-break: break-all; color: #e2e8f0; margin-bottom: 4px;">${data.final_url}</div>
                        <div style="font-size: 9px; color: #475569;">Geprüft via Google Safe Browsing Cache</div>
                    `;
                } else {
                    tooltipEl.innerHTML = `
                        <div class="unshorten-tooltip-title">Security Inspector</div>
                        <div style="color: #f59e0b;">Verbindungsfehler zur Pi API</div>
                    `;
                }
            } catch (err) {
                tooltipEl.innerHTML = `
                    <div class="unshorten-tooltip-title">Security Inspector</div>
                    <div style="color: #94a3b8;">Threat-API unerreichbar</div>
                `;
            }
        });

        link.addEventListener("mouseleave", () => {
            if (tooltipEl) {
                tooltipEl.remove();
                tooltipEl = null;
            }
        });
    });
}

/**
 * Click username intercept -> Injects threat dossiers inside native Twitch User Cards
 */
document.body.addEventListener("click", (e) => {
    // Check if clicked element was username or is descendant of author element
    const authorEl = e.target.closest(".chat-author__display-name") || 
                     e.target.closest("[data-a-target='chat-message-username']") || 
                     e.target.closest(".chat-line__username") || 
                     e.target.closest("[data-a-target='chat-user-card-link']");
                     
    if (authorEl) {
        const rawName = authorEl.innerText.trim();
        const username = rawName.toLowerCase().replace(/[^a-z0-9_]/gi, '');
        
        // Wait briefly for Twitch's native card popup to be injected on the DOM, then process
        setTimeout(() => injectDossierIntoTwitchCard(username), 200);
    }
});

async function injectDossierIntoTwitchCard(username) {
    // Query native viewer cards elements
    const cardContainer = document.querySelector("[data-a-target='user-card']") || 
                          document.querySelector(".chat-viewer-card") || 
                          document.querySelector("div[class*='UserCard']");
                          
    if (!cardContainer) return;
    
    // Prevent duplicate injections
    if (cardContainer.querySelector(".th-quick-panel")) return;

    // Fetch quick-panel UI placeholder layout
    const panel = document.createElement("div");
    panel.className = "th-quick-panel";
    panel.innerHTML = `<div class="th-panel-row" style="color: #64748b;">Lade Pi-Bedrohungsprofil...</div>`;
    
    // Append to bottom of viewer card
    cardContainer.appendChild(panel);

    try {
        const response = await fetch(`http://${backendHost}/api/users/${username}`);
        if (!response.ok) {
            panel.innerHTML = `<div class="th-panel-row" style="color: #475569;">Kein Dossier im System vorhanden. (Silent Mode: Neuer User)</div>`;
            return;
        }

        const data = await response.json();
        const u = data.user;
        const scoreColor = u.risk_score >= 75 ? '#ef4444' : u.risk_score >= 40 ? '#f59e0b' : '#10b981';
        
        // Render Dossier Details
        panel.innerHTML = `
            <div style="font-weight: 800; text-transform: uppercase; font-size: 10px; color: #818cf8; letter-spacing: 0.5px; margin-bottom: 8px; display: flex; justify-content: space-between;">
                <span>Pi Threat intelligence</span>
                <span style="color: ${scoreColor}">RISK: ${u.risk_score}%</span>
            </div>
            
            <div class="th-panel-row">
                <span class="th-panel-label">Vertrauenswert:</span>
                <span class="th-panel-value" style="color: #10b981;">${u.trust_score}%</span>
            </div>
            <div class="th-panel-row">
                <span class="th-panel-label">First Seen:</span>
                <span class="th-panel-value">${new Date(u.first_seen_at).toLocaleDateString('de-DE')}</span>
            </div>
            <div class="th-panel-row">
                <span class="th-panel-label">Whitelisted:</span>
                <span class="th-panel-value" style="color: ${u.is_whitelisted ? '#10b981' : '#ef4444'}">${u.is_whitelisted ? 'JA' : 'NEIN'}</span>
            </div>
            
            <div class="th-panel-row" style="margin-top: 6px; font-weight: bold; font-size: 10px; color: #64748b;">Notizen:</div>
            <div class="th-panel-notes">${u.mod_notes || 'Keine Mod-Notizen verfasst.'}</div>
            
            <button id="th-toggle-whitelist-btn" style="width: 100%; margin-top: 8px; background-color: #1e1b4b; border: 1px solid #312e81; color: #c7d2fe; font-size: 10px; padding: 4px; border-radius: 4px; font-weight: bold; cursor: pointer; transition: background-color 0.2s;">
                ${u.is_whitelisted ? 'Whitelist entfernen' : 'Whitelisten (Clear Risk)'}
            </button>
        `;

        // Interactive click event inside Twitch usercard to toggle Whitelist
        const btn = panel.querySelector("#th-toggle-whitelist-btn");
        btn.addEventListener("click", async () => {
            try {
                btn.innerText = "Processing...";
                const wlRes = await fetch(`http://${backendHost}/api/users/${u.twitch_id}/whitelist`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ is_whitelisted: !u.is_whitelisted })
                });
                
                if (wlRes.ok) {
                    // Re-render immediately
                    panel.remove();
                    injectDossierIntoTwitchCard(username);
                } else {
                    btn.innerText = "Error toggling";
                }
            } catch (err) {
                console.error(err);
                btn.innerText = "Failed";
            }
        });

    } catch (err) {
        console.error(err);
        panel.innerHTML = `<div class="th-panel-row" style="color: #ef4444;">Dossier-API nicht erreichbar.</div>`;
    }
}
