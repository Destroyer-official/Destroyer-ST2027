"""
Security Error Handler Module

Provides comprehensive error handling for the P2P chat system with:
- Network retry logic with exponential backoff
- Cryptographic error handling
- Connection loss handling
- Graceful shutdown with state preservation

Requirements: 2.1, 2.2, 2.3, 2.4, 2.5
"""

import asyncio
import logging
import traceback
from session_shutdown import SessionShutdown
from datetime import datetime
from typing import Callable, Dict, Any, Optional
from dataclasses import dataclass, asdict

try:
    from audit_logging_system import AuditEventType, AuditSeverity
    AUDIT_AVAILABLE = True
except ImportError:
    AUDIT_AVAILABLE = False
    logging.warning("AuditLogger not available for error handler")

logger = logging.getLogger(__name__)


@dataclass
class ErrorContext:
    """Context information for error handling."""
    error_type: str
    error_message: str
    peer_id: Optional[str]
    operation: str
    timestamp: datetime
    stack_trace: str
    retry_count: int = 0
    recoverable: bool = True
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        data = asdict(self)
        data['timestamp'] = self.timestamp.isoformat()
        return data


class SecurityErrorHandler(SessionShutdown):
    """
    Comprehensive error handler for security-critical operations.
    
    Provides:
    - Exponential backoff retry logic for transient failures
    - Comprehensive error logging with full context
    - Connection loss handling with resource cleanup
    - Graceful shutdown with state preservation
    
    Requirements: 2.1, 2.2, 2.3, 2.4, 2.5
    """
    
    def __init__(self, audit_logger: Optional[Any] = None):
        """
        Initialize the security error handler.
        
        Args:
            audit_logger: Optional AuditLogger instance for security event logging
        """
        self.audit_logger = audit_logger
        self.retry_config = {
            'max_attempts': 3,
            'base_delay': 1.0,  # Base delay in seconds
            'max_delay': 4.0    # Maximum delay in seconds
        }
        self.unsent_messages_dir = "unsent_messages"
        
        logger.info("SecurityErrorHandler initialized")
    
    async def with_retry(self, operation: Callable, context: Dict[str, Any]) -> Any:
        """
        Execute an operation with exponential backoff retry logic.
        
        This method implements retry logic for transient network failures:
        - Attempts operation up to 3 times
        - Uses exponential backoff: 1s, 2s, 4s
        - Logs each retry attempt
        - Returns None after exhausting retries
        
        Args:
            operation: Async callable to execute
            context: Context dictionary with operation details
            
        Returns:
            Result of operation if successful, None if all retries exhausted
            
        Requirements: 2.1
        """
        max_attempts = self.retry_config['max_attempts']
        base_delay = self.retry_config['base_delay']
        
        for attempt in range(max_attempts):
            try:
                logger.debug(f"Executing operation (attempt {attempt + 1}/{max_attempts}): {context.get('operation', 'unknown')}")
                result = await operation()
                
                if attempt > 0:
                    # Log successful retry
                    logger.info(f"Operation succeeded after {attempt + 1} attempts")
                    if self.audit_logger and AUDIT_AVAILABLE:
                        self.audit_logger.log_event(
                            AuditEventType.SYSTEM_STARTUP,  # Using available event type
                            f"Operation succeeded after {attempt + 1} retries",
                            AuditSeverity.INFO,
                            {
                                'operation': context.get('operation', 'unknown'),
                                'peer_id': context.get('peer_id'),
                                'attempts': attempt + 1
                            }
                        )
                
                return result
                
            except asyncio.CancelledError:
                # Don't retry cancelled operations
                logger.info("Operation cancelled, not retrying")
                raise
                
            except Exception as e:
                error_msg = str(e)
                is_last_attempt = (attempt == max_attempts - 1)
                
                if is_last_attempt:
                    # Final attempt failed
                    logger.error(f"Operation failed after {max_attempts} attempts: {error_msg}")
                    
                    error_context = ErrorContext(
                        error_type=type(e).__name__,
                        error_message=error_msg,
                        peer_id=context.get('peer_id'),
                        operation=context.get('operation', 'unknown'),
                        timestamp=datetime.now(),
                        stack_trace=traceback.format_exc(),
                        retry_count=max_attempts,
                        recoverable=False
                    )
                    
                    self.log_and_notify(e, error_context.to_dict())
                    return None
                else:
                    # Calculate delay with exponential backoff
                    delay = min(base_delay * (2 ** attempt), self.retry_config['max_delay'])
                    
                    logger.warning(f"Operation failed (attempt {attempt + 1}/{max_attempts}): {error_msg}. Retrying in {delay}s...")
                    
                    # Log retry attempt
                    if self.audit_logger and AUDIT_AVAILABLE:
                        self.audit_logger.log_event(
                            AuditEventType.SYSTEM_STARTUP,  # Using available event type
                            f"Retrying operation after failure (attempt {attempt + 1})",
                            AuditSeverity.LOW,
                            {
                                'operation': context.get('operation', 'unknown'),
                                'peer_id': context.get('peer_id'),
                                'error': error_msg,
                                'retry_delay': delay,
                                'attempt': attempt + 1
                            }
                        )
                    
                    await asyncio.sleep(delay)
        
        return None
    
    def log_and_notify(self, error: Exception, context: Dict[str, Any]) -> None:
        """
        Log error comprehensively and notify user with clear message.
        
        This method provides comprehensive error logging:
        - Logs to application logger with full stack trace
        - Logs to audit system with security context
        - Displays user-friendly error message
        - Includes operation details and peer information
        
        Args:
            error: The exception that occurred
            context: Context dictionary with error details
            
        Requirements: 2.2, 2.5
        """
        error_type = context.get('error_type', type(error).__name__)
        error_message = context.get('error_message', str(error))
        operation = context.get('operation', 'unknown')
        peer_id = context.get('peer_id', 'unknown')
        stack_trace = context.get('stack_trace', traceback.format_exc())
        
        # Log to application logger
        logger.error(
            f"Error in {operation}: {error_type} - {error_message}\n"
            f"Peer: {peer_id}\n"
            f"Stack trace:\n{stack_trace}"
        )
        
        # Log to audit system
        if self.audit_logger and AUDIT_AVAILABLE:
            severity = AuditSeverity.HIGH if context.get('recoverable', True) else AuditSeverity.CRITICAL
            
            self.audit_logger.log_event(
                AuditEventType.SECURITY_VIOLATION,
                f"Error in {operation}: {error_message}",
                severity,
                {
                    'error_type': error_type,
                    'error_message': error_message,
                    'operation': operation,
                    'peer_id': peer_id,
                    'stack_trace': stack_trace,
                    'retry_count': context.get('retry_count', 0),
                    'recoverable': context.get('recoverable', True),
                    'timestamp': context.get('timestamp', datetime.now().isoformat())
                }
            )
        
        # Notify user with clear message
        print(f"\n[FAIL] Error: {error_message}")
        print(f"   Operation: {operation}")
        if peer_id != 'unknown':
            print(f"   Peer: {peer_id}")
        print(f"   Type: {error_type}")
        
        # Provide troubleshooting hints based on error type
        if 'network' in error_type.lower() or 'connection' in error_type.lower():
            print(f"   [TIP] Check your network connection and firewall settings")
        elif 'crypto' in error_type.lower() or 'encryption' in error_type.lower():
            print(f"   [TIP] This may indicate a protocol mismatch or corrupted data")
        elif 'timeout' in error_type.lower():
            print(f"   [TIP] The peer may be unresponsive or network latency is high")
        
        print(f"   Check logs for detailed information")
    
    async def handle_connection_loss(self, peer_id: str, session_context=None) -> None:
        """Audit the disconnect without making cleanup depend on the audit sink."""
        try:
            if self.audit_logger and AUDIT_AVAILABLE:
                self.audit_logger.log_event(
                    AuditEventType.CONNECTION_CLOSED, "Connection lost",
                    AuditSeverity.MEDIUM, {"peer_id": peer_id},
                )
        except Exception:
            logger.error("Connection loss audit failed")
        finally:
            await self._finish_sessions([(peer_id, session_context)])

    async def graceful_shutdown(self, active_sessions: Dict[str, Dict[str, Any]]) -> None:
        """Report failures separately from attempted cleanup."""
        try:
            if self.audit_logger and AUDIT_AVAILABLE:
                self.audit_logger.log_event(
                    AuditEventType.SYSTEM_SHUTDOWN, "Graceful shutdown initiated",
                    AuditSeverity.INFO, {"active_sessions": len(active_sessions)},
                )
        except Exception:
            logger.error("Shutdown audit failed")
        finally:
            try:
                await self._finish_sessions(list(active_sessions.items()))
            finally:
                for operation in ("flush_buffer", "close"):
                    try:
                        action = getattr(self.audit_logger, operation, None)
                        if action is not None:
                            action()
                    except Exception:
                        logger.error("Audit %s failed", operation)


# Convenience function for creating error handler
def create_error_handler(audit_logger: Optional[Any] = None) -> SecurityErrorHandler:
    """
    Create a SecurityErrorHandler instance.
    
    Args:
        audit_logger: Optional AuditLogger instance
        
    Returns:
        SecurityErrorHandler instance
    """
    return SecurityErrorHandler(audit_logger)
