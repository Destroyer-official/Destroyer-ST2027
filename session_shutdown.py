"""Shared teardown for Python compatibility sessions."""

import asyncio
import hashlib
import json
import logging
import os
from pathlib import Path
import secrets
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


class SessionShutdown:
    async def _save_unsent_messages(self, peer_id, messages):
        """Lab-only encrypted queue. A disabled or failed write never counts as saved."""
        if os.getenv("P2P_PERSIST_QUEUE", "").lower() != "true":
            return False
        try:
            from production_gate import is_production
            if is_production():
                return False
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            key = os.environ.get("P2P_QUEUE_KEY")
            if not key:
                return False
            salt = secrets.token_bytes(32)
            nonce = secrets.token_bytes(12)
            iterations = max(220000, int(os.getenv("P2P_QUEUE_PBKDF2_ITERATIONS", "220000")))
            derived = hashlib.pbkdf2_hmac("sha512", key.encode(), salt, iterations, dklen=32)
            payload = json.dumps({
                "peer_id": peer_id, "timestamp": datetime.now(timezone.utc).isoformat(),
                "messages": messages,
            }).encode()
            ciphertext = AESGCM(derived).encrypt(nonce, payload, b"SecureP2P::UnsentQueue::v2.0")
            directory = Path(self.unsent_messages_dir)
            directory.mkdir(mode=0o700, exist_ok=True)
            if directory.is_symlink() or getattr(directory, "is_junction", lambda: False)():
                return False
            filename = directory / (secrets.token_hex(24) + ".enc")
            fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "wb") as output:
                    output.write(b"ENC_QUEUE_V2" + salt + nonce + ciphertext)
                    output.flush()
                    os.fsync(output.fileno())
            except Exception:
                filename.unlink(missing_ok=True)
                raise
            return True
        except Exception:
            logger.error("Encrypted queue write failed")
            return False

    @staticmethod
    def _release(context):
        """Initiate close and clean both key owners before any cancellable wait."""
        complete = True
        writer = context.get("writer")
        if writer is not None:
            try:
                writer.close()
            except Exception:
                complete = False
                logger.warning("Transport close failed")
        for name in ("double_ratchet", "hybrid_kex"):
            owner = context.get(name)
            if owner is not None:
                try:
                    cleanup = (getattr(owner, "secure_cleanup", None)
                               or getattr(owner, "wipe", None)
                               or getattr(owner, "cleanup", None))
                    if cleanup is None or cleanup() is False:
                        complete = False
                except Exception:
                    complete = False
                    logger.error("Session key cleanup could not be confirmed")
        return complete

    async def _cleanup_session_resources(self, peer_id, session_context):
        return await self._finish_sessions([(peer_id, session_context)], save=False)

    async def _finish_sessions(self, sessions, *, save=True):
        saved = pending = 0
        complete = True
        for _, context in sessions:
            if not self._release(context or {}):
                complete = False
        for peer_id, context in sessions:
            context = context or {}
            messages = context.get("unsent_messages", [])
            if save and messages:
                pending += len(messages)
                if await self._save_unsent_messages(peer_id, messages):
                    saved += len(messages)
            writer = context.get("writer")
            if writer is not None:
                try:
                    await asyncio.wait_for(writer.wait_closed(), timeout=5)
                except Exception:
                    complete = False
                    logger.warning("Transport close could not be confirmed")
        if pending:
            print(f"Unsent messages: {pending}. Saved encrypted: {saved}. Unsaved: {pending - saved}.")
        if not complete:
            print("[WARNING] Session cleanup incomplete.")
        return complete
