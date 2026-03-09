"""Argus — OpenTelemetry instrumentation.

Provides structured tracing for every scan, file analysis, and AI call.
Falls back gracefully when OTEL endpoint is unavailable.
"""

from __future__ import annotations

import functools
import logging
from collections.abc import Callable
from contextlib import contextmanager
from typing import Any, TypeVar

import structlog
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter
from opentelemetry.trace import Span, Status, StatusCode

F = TypeVar("F", bound=Callable[..., Any])

_tracer: trace.Tracer | None = None
_log: structlog.BoundLogger = structlog.get_logger("argus.otel")


def configure_otel(
    service_name: str,
    endpoint: str,
    enabled: bool = True,
    console_debug: bool = False,
) -> trace.Tracer:
    """Bootstrap OpenTelemetry tracing.

    Args:
        service_name: OTEL service.name resource attribute.
        endpoint: OTLP gRPC collector endpoint.
        enabled: When False, uses a no-op tracer.
        console_debug: Also emit spans to stdout (dev mode).

    Returns:
        Configured tracer instance.
    """
    global _tracer  # noqa: PLW0603

    if not enabled:
        trace.set_tracer_provider(trace.NoOpTracerProvider())
        _tracer = trace.get_tracer(service_name)
        _log.info("otel.disabled", reason="enabled=False")
        return _tracer

    resource = Resource.create(
        {
            "service.name": service_name,
            "service.version": "1.0.0",
            "deployment.environment": "production",
        }
    )
    provider = TracerProvider(resource=resource)

    # OTLP exporter — non-fatal if collector is down.
    try:
        otlp_exporter = OTLPSpanExporter(endpoint=endpoint, insecure=True)
        provider.add_span_processor(BatchSpanProcessor(otlp_exporter))
        _log.info("otel.otlp_exporter.configured", endpoint=endpoint)
    except Exception as exc:  # noqa: BLE001
        _log.warning("otel.otlp_exporter.failed", error=str(exc))

    if console_debug:
        provider.add_span_processor(BatchSpanProcessor(ConsoleSpanExporter()))

    trace.set_tracer_provider(provider)
    _tracer = trace.get_tracer(service_name)
    _log.info("otel.initialized", service=service_name)
    return _tracer


def get_tracer() -> trace.Tracer:
    """Return the global tracer, initializing a no-op one if needed."""
    if _tracer is None:
        return trace.get_tracer("argus")
    return _tracer


@contextmanager
def span(
    name: str,
    attributes: dict[str, str | int | float | bool] | None = None,
) -> Any:
    """Context manager that wraps a block in an OTEL span.

    Args:
        name: Span name.
        attributes: Optional key/value span attributes.

    Yields:
        The active OTEL Span.
    """
    tracer = get_tracer()
    with tracer.start_as_current_span(name) as active_span:
        if attributes:
            for key, value in attributes.items():
                active_span.set_attribute(key, value)
        try:
            yield active_span
        except Exception as exc:
            active_span.set_status(Status(StatusCode.ERROR, str(exc)))
            active_span.record_exception(exc)
            raise


def traced(span_name: str | None = None, **default_attrs: str | int | float | bool) -> Callable[[F], F]:
    """Decorator: wraps an async function in an OTEL span.

    Args:
        span_name: Override span name (defaults to function qualified name).
        **default_attrs: Static span attributes baked in at decoration time.

    Returns:
        Decorated async function.
    """

    def decorator(func: F) -> F:
        import asyncio
        import functools

        name = span_name or f"{func.__module__}.{func.__qualname__}"

        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            with get_tracer().start_as_current_span(name) as active_span:
                for k, v in default_attrs.items():
                    active_span.set_attribute(k, v)
                try:
                    result = await func(*args, **kwargs)
                    active_span.set_status(Status(StatusCode.OK))
                    return result
                except Exception as exc:
                    active_span.set_status(Status(StatusCode.ERROR, str(exc)))
                    active_span.record_exception(exc)
                    raise

        return wrapper  # type: ignore[return-value]

    return decorator


def configure_structured_logging(log_level: str = "INFO") -> None:
    """Configure structlog with human-readable [LEVEL] timestamp format."""
    import sys
    level = getattr(logging, log_level.upper(), logging.INFO)

    # Silence noisy OTEL gRPC retry logs.
    logging.getLogger("opentelemetry.exporter.otlp").setLevel(logging.CRITICAL)
    logging.getLogger("opentelemetry").setLevel(logging.CRITICAL)
    logging.getLogger("grpc").setLevel(logging.CRITICAL)

    root = logging.getLogger()
    root.setLevel(level)
    if not root.handlers:
        h = logging.StreamHandler(sys.stderr)
        h.setFormatter(logging.Formatter("%(message)s"))
        root.addHandler(h)
    else:
        for h in root.handlers:
            h.setLevel(level)
            h.setFormatter(logging.Formatter("%(message)s"))

    def _pad_level(logger, method, event_dict):
        lvl = event_dict.get("level", "info").upper()
        event_dict["level"] = f"{lvl:<8}"
        return event_dict

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            _pad_level,
            structlog.processors.TimeStamper(fmt="%H:%M:%S"),
            structlog.dev.ConsoleRenderer(colors=True),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(),
    )
