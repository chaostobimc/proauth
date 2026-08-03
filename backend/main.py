import os
import re
import datetime
import logging
import asyncio
import hashlib
from typing import List, Dict, Any, Optional
from pydantic import BaseModel

import uvicorn
import psutil
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select, desc, text
from sqlalchemy.ext.asyncio import AsyncSession

# Import modules from our project
from .database import (
    init_db, async_session, get_or_create_user, save_chat_log, 
    update_user_risk_score, get_user_dossier, User, ChatLog
)
from .ai_engine import AIEngine
from .link_inspector import LinkInspector

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("TwitchThreatHub")

# Initialize core modules
ai_engine = AIEngine()
link_inspector = LinkInspector(api_key=os.getenv("SAFE_BROWSING_API_KEY"))

# FastAPI App
app = FastAPI(
    title="Twitch Threat Hub Backend",
    description="Dezentrales, hochperformantes Moderations- & Threat-Intelligence-System optimiert für Raspberry Pi 5.",
    version="1.0.0"
)

# Enable CORS for Twitch pages (browser extensions) and the Pi Web Dashboard
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], # In production, restrict to Twitch.tv and Dashboard IP
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# WebSocket Connection Manager
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info(f"WebSocket client connected. Total clients: {len(self.active_connections)}")

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            logger.info(f"WebSocket client disconnected. Total clients: {len(self.active_connections)}")

    async def broadcast(self, message: Dict[str, Any]):
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception as e:
                # Catch closed socket write failures; they are pruned on disconnect but can occasionally happen
                logger.debug(f"Failed to send WS broadcast: {e}")

ws_manager = ConnectionManager()

# Main Threat Intel Manager
class ThreatIntelManager:
    def __init__(self):
        self.bot = None

    async def process_message(
        self, 
        twitch_id: str, 
        username: str, 
        message_text: str, 
        account_created_at: Optional[datetime.datetime] = None
    ) -> Dict[str, Any]:
        """Processes any incoming chat message through the multi-layer pipeline."""
        username = username.lower()
        
        # 1. Deterministic Account Creation Fallback for Testing / Lack of Twitch API
        if not account_created_at:
            async with async_session() as session:
                result = await session.execute(select(User).filter(User.twitch_id == twitch_id))
                user = result.scalar_one_or_none()
                if user and user.account_created_at:
                    account_created_at = user.account_created_at
                else:
                    # Deterministic hash age generator - ensures name history features are stable
                    name_hash = int(hashlib.md5(username.encode()).hexdigest(), 16)
                    age_days = (name_hash % 120) + 1 # deterministically 1 to 120 days old
                    account_created_at = datetime.datetime.utcnow() - datetime.timedelta(days=age_days)

        # 2. Extract and inspect URLs
        link_regex = re.compile(r'https?://[^\s]+')
        found_links = link_regex.findall(message_text)
        
        is_unsafe_link = False
        inspected_links = []
        
        async with async_session() as session:
            for raw_url in found_links:
                # Strip trailing punctuation marks common in chat
                url = raw_url.rstrip('.,!?;)"\'')
                inspected = await link_inspector.inspect_url(url, session)
                inspected_links.append(inspected)
                if not inspected.get("is_safe", True):
                    is_unsafe_link = True

        # 3. Scan for leaks and sensitive doxxing patterns
        doxxing_matches = ai_engine.analyze_regex(message_text)

        # 4. Run BERT Toxicity Inference
        toxicity_scores = await ai_engine.analyze_toxicity(message_text)
        toxicity_score = toxicity_scores.get("toxicity", 0.0)

        # 5. Compute Risk Score & Threat Reasons
        risk_score, reasons = ai_engine.calculate_risk_score(
            toxicity_scores=toxicity_scores,
            account_created_at=account_created_at,
            doxxing_matches=doxxing_matches,
            is_unsafe_link=is_unsafe_link
        )

        # 6. Database storage & user scoring update
        async with async_session() as session:
            db_user = await get_or_create_user(session, twitch_id, username, account_created_at)
            
            # Whitelist logic
            if db_user.is_whitelisted:
                risk_score = 0.0
                reasons = ["User Whitelisted"]

            flagged_reason = ", ".join(reasons) if reasons else None
            
            log_entry = await save_chat_log(
                session=session,
                twitch_id=twitch_id,
                message_text=message_text,
                flagged_reason=flagged_reason,
                toxicity_score=toxicity_score,
                risk_at_time=risk_score
            )
            
            if not db_user.is_whitelisted:
                await update_user_risk_score(session, twitch_id, risk_score)

        # 7. Construct WS response
        event_payload = {
            "type": "threat_alert",
            "log_id": log_entry.id,
            "twitch_id": twitch_id,
            "username": username,
            "message_text": message_text,
            "flagged_reason": flagged_reason,
            "toxicity_score": toxicity_score,
            "risk_score": risk_score,
            "inspected_links": inspected_links,
            "doxxing_matches": doxxing_matches,
            "timestamp": log_entry.timestamp.isoformat()
        }

        # 8. Broadcast immediately to all connected Dashboards and Chrome Extensions
        await ws_manager.broadcast(event_payload)
        return event_payload

threat_manager = ThreatIntelManager()

# TwitchIO Bot Configuration
TWITCH_TOKEN = os.getenv("TWITCH_OAUTH_TOKEN")
TWITCH_CHANNEL = os.getenv("TWITCH_CHANNEL")

if TWITCH_TOKEN and TWITCH_CHANNEL:
    from twitchio.ext import commands
    
    class TwitchIOBot(commands.Bot):
        def __init__(self):
            super().__init__(token=TWITCH_TOKEN, prefix="!", initial_channels=[TWITCH_CHANNEL])

        async def event_ready(self):
            logger.info(f"Twitch Silent Threat Monitor Connected to IRC! Listening on channel: #{TWITCH_CHANNEL}")

        async def event_message(self, message):
            # Ignore self
            if message.echo:
                return
            
            # Execute Threat Assessment Pipeline asynchronously
            asyncio.create_task(
                threat_manager.process_message(
                    twitch_id=message.author.id,
                    username=message.author.name,
                    message_text=message.content
                )
            )

    threat_manager.bot = TwitchIOBot()
else:
    logger.info("No Twitch OAuth credentials provided. System running in Standalone API/WebSocket mode.")


# FastAPI Lifecycle Handlers
@app.on_event("startup")
async def startup_event():
    # 1. Initialize Database & Set WAL Mode
    await init_db()
    
    # 2. Boot up local BERT engine (Non-blocking pipeline loading)
    asyncio.create_task(ai_engine.initialize())
    
    # 3. Start TwitchBot if credentials were found
    if threat_manager.bot:
        asyncio.create_task(threat_manager.bot.start())
        
    # 4. Boot up Traffic Simulator if requested or if TwitchBot is absent (for easier demo out-of-the-box)
    if os.getenv("SIMULATE_TRAFFIC", "true").lower() == "true":
        asyncio.create_task(simulate_traffic_loop())

async def simulate_traffic_loop():
    logger.info("Initializing background chat simulator (Demo Traffic Loop is ACTIVE)...")
    import random
    
    # Pre-crafted realistic messages simulating chat
    demo_scenarios = [
        ("12903822", "gaming_fanatic", "Wow what a fantastic play, streamer!"),
        ("33410294", "newbie_twitcher", "Hello, I just discovered the channel!"),
        ("90182302", "crypto_shill_x", "Get 1000 free followers and sub gifts instantly on http://bit.ly/3gH1JpS ! Join now!"),
        ("44910293", "toxic_hater", "This stream is pure garbage, what an absolute idiot! Quit gaming!"),
        ("55102931", "scam_bot_9", "Earn $500/day working from home: check out twitch-rewards.gg/promo!"),
        ("11029384", "leaker_dox", "I found where he lives: Hauptstraße 14, 10115 Berlin. Call him to annoy him: 017612345678"),
        ("88192301", "dev_ops_guy", "My home server IP is 192.168.1.105, testing docker setups."),
        ("99281312", "helpful_mod", "Please remember to be kind and follow Twitch terms of service.")
    ]
    
    while True:
        try:
            # Send simulated event every 6-12 seconds
            await asyncio.sleep(random.uniform(6.0, 12.0))
            if ws_manager.active_connections:
                twitch_id, username, msg = random.choice(demo_scenarios)
                await threat_manager.process_message(
                    twitch_id=twitch_id,
                    username=username,
                    message_text=msg
                )
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.error(f"Error in traffic simulation task: {e}")


# FastAPI REST API Endpoints

class NotesRequest(BaseModel):
    notes: str

class WhitelistRequest(BaseModel):
    is_whitelisted: bool

class LinkCheckRequest(BaseModel):
    url: str

@app.get("/api/metrics")
async def get_metrics():
    """Gathers Pi 5 operating statistics and threat history database metrics."""
    try:
        # DB Metrics
        async with async_session() as session:
            total_users = (await session.execute(text("SELECT COUNT(*) FROM users"))).scalar() or 0
            total_logs = (await session.execute(text("SELECT COUNT(*) FROM chat_logs"))).scalar() or 0
            total_flagged = (await session.execute(text("SELECT COUNT(*) FROM chat_logs WHERE flagged_reason IS NOT NULL"))).scalar() or 0
            total_links = (await session.execute(text("SELECT COUNT(*) FROM link_cache"))).scalar() or 0
            
        # OS / CPU / RAM metrics via psutil
        cpu_usage = psutil.cpu_percent()
        memory = psutil.virtual_memory()
        ram_usage = memory.percent
        
        # Pi 5 temperature query fallback
        cpu_temp = 38.5
        try:
            if os.path.exists("/sys/class/thermal/thermal_zone0/temp"):
                with open("/sys/class/thermal/thermal_zone0/temp", "r") as f:
                    cpu_temp = float(f.read().strip()) / 1000.0
        except Exception:
            pass
            
        return {
            "system": {
                "cpu_usage": cpu_usage,
                "ram_usage": ram_usage,
                "cpu_temp": round(cpu_temp, 1),
                "os": "Linux/Debian (Pi 5)" if os.name != "nt" else "Windows/MacOS (Dev Mode)"
            },
            "database": {
                "total_users": total_users,
                "total_logs": total_logs,
                "total_flagged": total_flagged,
                "total_links": total_links
            }
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/users/{username_or_id}")
async def get_user(username_or_id: str):
    """Retrieves full intelligence report/dossier on any specific Twitch user."""
    async with async_session() as session:
        dossier = await get_user_dossier(session, username_or_id)
        if not dossier:
            raise HTTPException(status_code=404, detail="User not found in Threat Intel database.")
        return dossier

@app.post("/api/users/{twitch_id}/notes")
async def update_notes(twitch_id: str, payload: NotesRequest):
    """Saves moderator annotations on a user."""
    async with async_session() as session:
        result = await session.execute(select(User).filter(User.twitch_id == twitch_id))
        user = result.scalar_one_or_none()
        if not user:
            raise HTTPException(status_code=404, detail="User not found.")
        user.mod_notes = payload.notes
        await session.commit()
        return {"success": True, "message": "User notes modified."}

@app.post("/api/users/{twitch_id}/whitelist")
async def toggle_whitelist(twitch_id: str, payload: WhitelistRequest):
    """Flags a user as whitelisted (skips threat intelligence calculation)."""
    async with async_session() as session:
        result = await session.execute(select(User).filter(User.twitch_id == twitch_id))
        user = result.scalar_one_or_none()
        if not user:
            raise HTTPException(status_code=404, detail="User not found.")
        
        user.is_whitelisted = payload.is_whitelisted
        if payload.is_whitelisted:
            user.risk_score = 0.0
            user.trust_score = 100.0
            
        await session.commit()
        
        # Notify WebSocket of updates
        await ws_manager.broadcast({
            "type": "user_update",
            "twitch_id": twitch_id,
            "is_whitelisted": user.is_whitelisted,
            "risk_score": user.risk_score,
            "trust_score": user.trust_score
        })
        return {"success": True, "is_whitelisted": user.is_whitelisted}

@app.get("/api/logs")
async def get_logs(limit: int = 50, category: Optional[str] = None):
    """Retrieves threat assessment history filtered by classification category."""
    async with async_session() as session:
        # Join query to fetch message with matching user details
        stmt = select(ChatLog, User.current_username).join(User, ChatLog.twitch_id == User.twitch_id)
        
        if category:
            cat = category.lower()
            if cat == "doxxing":
                stmt = stmt.filter(ChatLog.flagged_reason.like("%Doxxing%"))
            elif cat == "phishing":
                stmt = stmt.filter(ChatLog.flagged_reason.like("%Phishing%"))
            elif cat == "toxic":
                stmt = stmt.filter(
                    ChatLog.flagged_reason.like("%Toxicity%") | 
                    ChatLog.flagged_reason.like("%Hate%") | 
                    ChatLog.flagged_reason.like("%Insult%")
                )
            elif cat == "flagged":
                stmt = stmt.filter(ChatLog.flagged_reason.is_not(None))
                
        stmt = stmt.order_by(desc(ChatLog.timestamp)).limit(limit)
        result = await session.execute(stmt)
        rows = result.all()
        
        return [
            {
                "id": log.id,
                "twitch_id": log.twitch_id,
                "username": username,
                "message_text": log.message_text,
                "flagged_reason": log.flagged_reason,
                "toxicity_score": log.toxicity_score,
                "risk_score": log.risk_at_time,
                "timestamp": log.timestamp.isoformat()
            }
            for log, username in rows
        ]

@app.post("/api/check-link")
async def force_check_link(payload: LinkCheckRequest):
    """Manually inspects a link and unshorts/checks Google Safe Browsing on demand."""
    async with async_session() as session:
        res = await link_inspector.inspect_url(payload.url, session)
        return res


# WebSockets Live Threat Feed & Interactive Intercepts
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            # Receive text payload from connected clients
            data = await websocket.receive_json()
            
            # If the client (browser extension) sends DOM intercept messages directly to Pi for AI check:
            if data.get("type") == "chat_message":
                twitch_id = data.get("twitch_id")
                username = data.get("username")
                message_text = data.get("message_text")
                
                if twitch_id and username and message_text:
                    # Run threat engine asynchronously
                    asyncio.create_task(
                        threat_manager.process_message(
                            twitch_id=str(twitch_id),
                            username=str(username),
                            message_text=str(message_text)
                        )
                    )
            elif data.get("type") == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception as e:
        logger.error(f"WebSocket execution experienced error: {e}")
        ws_manager.disconnect(websocket)


if __name__ == "__main__":
    # Start server
    uvicorn.run("backend.main:app", host="0.0.0.0", port=8000, reload=False)
