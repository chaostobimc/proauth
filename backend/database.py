import os
import datetime
from typing import Optional, List, Dict, Any
from sqlalchemy import Column, String, Integer, Float, Boolean, DateTime, ForeignKey, text, select, desc
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import declarative_base, relationship

# Database path - default to a local sqlite file
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite+aiosqlite:///../twitch_threat_hub.db")

# Create engine with high performance sqlite pragmas
async_engine = create_async_engine(
    DATABASE_URL, 
    echo=False,
    connect_args={"timeout": 30.0} # Avoid locking issues on Pi
)

Base = declarative_base()

class User(Base):
    __tablename__ = 'users'
    twitch_id = Column(String, primary_key=True, index=True)
    current_username = Column(String, nullable=False, index=True)
    account_created_at = Column(DateTime, nullable=True)
    first_seen_at = Column(DateTime, default=datetime.datetime.utcnow)
    risk_score = Column(Float, default=0.0) # 0 to 100
    trust_score = Column(Float, default=100.0) # 0 to 100
    mod_notes = Column(String, nullable=True)
    is_whitelisted = Column(Boolean, default=False)

    history = relationship("UsernameHistory", back_populates="user", cascade="all, delete-orphan", lazy="selectin")
    chat_logs = relationship("ChatLog", back_populates="user", cascade="all, delete-orphan", lazy="selectin")

class UsernameHistory(Base):
    __tablename__ = 'username_history'
    id = Column(Integer, primary_key=True, autoincrement=True)
    twitch_id = Column(String, ForeignKey('users.twitch_id', ondelete="CASCADE"), nullable=False, index=True)
    old_username = Column(String, nullable=False)
    changed_at = Column(DateTime, default=datetime.datetime.utcnow)

    user = relationship("User", back_populates="history")

class ChatLog(Base):
    __tablename__ = 'chat_logs'
    id = Column(Integer, primary_key=True, autoincrement=True)
    twitch_id = Column(String, ForeignKey('users.twitch_id', ondelete="CASCADE"), nullable=False, index=True)
    message_text = Column(String, nullable=False)
    flagged_reason = Column(String, nullable=True) # e.g. "toxicity, doxxing, phishing"
    toxicity_score = Column(Float, default=0.0)
    risk_at_time = Column(Float, default=0.0)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)

    user = relationship("User", back_populates="chat_logs")

class LinkCache(Base):
    __tablename__ = 'link_cache'
    url_hash = Column(String, primary_key=True)
    original_url = Column(String, nullable=False)
    final_url = Column(String, nullable=True)
    is_safe = Column(Boolean, default=True)
    checked_at = Column(DateTime, default=datetime.datetime.utcnow)

# Configure the sessionmaker
async_session = async_sessionmaker(async_engine, expire_on_commit=False, class_=AsyncSession)

async def init_db():
    """Initializes the database, creating tables and setting up WAL mode for SQLite."""
    async with async_engine.begin() as conn:
        # SQLite WAL mode is highly recommended for multi-threaded/async environments to prevent blocking
        await conn.execute(text("PRAGMA journal_mode=WAL;"))
        await conn.execute(text("PRAGMA synchronous=NORMAL;"))
        await conn.run_sync(Base.metadata.create_all)

# Database operation helper functions
async def get_or_create_user(session: AsyncSession, twitch_id: str, username: str, account_created_at: Optional[datetime.datetime] = None) -> User:
    """Gets or creates a user and tracks name changes in the history."""
    username = username.lower()
    result = await session.execute(select(User).filter(User.twitch_id == twitch_id))
    user = result.scalar_one_or_none()

    if not user:
        user = User(
            twitch_id=twitch_id,
            current_username=username,
            account_created_at=account_created_at,
            first_seen_at=datetime.datetime.utcnow(),
            risk_score=0.0,
            trust_score=100.0,
            is_whitelisted=False
        )
        session.add(user)
        await session.commit()
    else:
        # Check if the username has changed
        if user.current_username != username:
            # Archive old name
            history_entry = UsernameHistory(
                twitch_id=twitch_id,
                old_username=user.current_username,
                changed_at=datetime.datetime.utcnow()
            )
            session.add(history_entry)
            
            # Update current name
            user.current_username = username
            await session.commit()
            
    return user

async def save_chat_log(
    session: AsyncSession, 
    twitch_id: str, 
    message_text: str, 
    flagged_reason: Optional[str], 
    toxicity_score: float, 
    risk_at_time: float
) -> ChatLog:
    """Saves a new chat log entry to SQLite."""
    log_entry = ChatLog(
        twitch_id=twitch_id,
        message_text=message_text,
        flagged_reason=flagged_reason,
        toxicity_score=toxicity_score,
        risk_at_time=risk_at_time,
        timestamp=datetime.datetime.utcnow()
    )
    session.add(log_entry)
    await session.commit()
    return log_entry

async def update_user_risk_score(session: AsyncSession, twitch_id: str, risk_score: float) -> Optional[User]:
    """Updates user risk and calculates matching trust score."""
    result = await session.execute(select(User).filter(User.twitch_id == twitch_id))
    user = result.scalar_one_or_none()
    if user:
        user.risk_score = min(max(risk_score, 0.0), 100.0)
        user.trust_score = 100.0 - user.risk_score
        await session.commit()
        return user
    return None

async def get_user_dossier(session: AsyncSession, username_or_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves full profile, name history, and recent chat logs for a user."""
    # Search by id or name
    username_or_id = username_or_id.lower()
    if username_or_id.isdigit():
        result = await session.execute(select(User).filter(User.twitch_id == username_or_id))
    else:
        result = await session.execute(select(User).filter(User.current_username == username_or_id))
        
    user = result.scalar_one_or_none()
    if not user:
        return None

    # Fetch Username History
    history_result = await session.execute(
        select(UsernameHistory)
        .filter(UsernameHistory.twitch_id == user.twitch_id)
        .order_by(desc(UsernameHistory.changed_at))
    )
    history = history_result.scalars().all()

    # Fetch Recent Logs (limit to 50)
    logs_result = await session.execute(
        select(ChatLog)
        .filter(ChatLog.twitch_id == user.twitch_id)
        .order_by(desc(ChatLog.timestamp))
        .limit(50)
    )
    logs = logs_result.scalars().all()

    return {
        "user": {
            "twitch_id": user.twitch_id,
            "current_username": user.current_username,
            "account_created_at": user.account_created_at.isoformat() if user.account_created_at else None,
            "first_seen_at": user.first_seen_at.isoformat(),
            "risk_score": user.risk_score,
            "trust_score": user.trust_score,
            "mod_notes": user.mod_notes,
            "is_whitelisted": user.is_whitelisted
        },
        "history": [
            {"old_username": h.old_username, "changed_at": h.changed_at.isoformat()}
            for h in history
        ],
        "logs": [
            {
                "id": l.id,
                "message_text": l.message_text,
                "flagged_reason": l.flagged_reason,
                "toxicity_score": l.toxicity_score,
                "risk_at_time": l.risk_at_time,
                "timestamp": l.timestamp.isoformat()
            }
            for l in logs
        ]
    }
