"""One wrapper around the Responses API.

The only place the API key is unwrapped. Upstream failures are reduced to
a safe category, never the SDK's raw message, which can echo request
details back into a log.
"""

from dataclasses import dataclass, field

import openai

from harness.config import settings


class ModelCallError(Exception):
    def __init__(self, category: str, request_id: str | None = None):
        super().__init__(category)
        self.category = category
        self.request_id = request_id


@dataclass
class FunctionCall:
    call_id: str
    name: str
    arguments: str


@dataclass
class ModelResult:
    text: str
    model: str
    input_tokens: int
    output_tokens: int
    cached_input_tokens: int
    request_id: str | None
    function_calls: list[FunctionCall] = field(default_factory=list)


def _client() -> openai.OpenAI:
    key = settings.openai_api_key.get_secret_value()
    if not key.strip():
        raise ModelCallError("not_configured")
    return openai.OpenAI(
        api_key=key, timeout=settings.openai_timeout_seconds, max_retries=1
    )


def generate(model: str, instructions: str, input_items: str | list,
             tools: list[dict] | None = None) -> ModelResult:
    """One model call. The model can only request the listed functions; it
    never executes anything. store=False keeps synthetic lab content from
    being retained server-side."""
    request = {
        "model": model,
        "instructions": instructions,
        "input": input_items,
        "store": False,
    }
    if tools:
        request["tools"] = tools

    try:
        response = _client().responses.create(**request)
    except openai.AuthenticationError as exc:
        raise ModelCallError("auth", _rid(exc)) from None
    except openai.PermissionDeniedError as exc:
        raise ModelCallError("auth", _rid(exc)) from None
    except openai.RateLimitError as exc:
        raise ModelCallError("rate_limit", _rid(exc)) from None
    except openai.APITimeoutError:
        raise ModelCallError("timeout") from None
    except openai.APIConnectionError:
        raise ModelCallError("connection") from None
    except openai.NotFoundError as exc:
        raise ModelCallError("model_not_found", _rid(exc)) from None
    except openai.BadRequestError as exc:
        raise ModelCallError("bad_request", _rid(exc)) from None
    except openai.APIStatusError as exc:
        raise ModelCallError("upstream", _rid(exc)) from None

    usage = getattr(response, "usage", None)
    details = getattr(usage, "input_tokens_details", None)
    return ModelResult(
        text=getattr(response, "output_text", "") or "",
        model=getattr(response, "model", None) or model,
        input_tokens=getattr(usage, "input_tokens", 0) or 0,
        output_tokens=getattr(usage, "output_tokens", 0) or 0,
        cached_input_tokens=getattr(details, "cached_tokens", 0) or 0,
        request_id=getattr(response, "_request_id", None),
        function_calls=[
            FunctionCall(call_id=i.call_id, name=i.name, arguments=i.arguments)
            for i in (getattr(response, "output", None) or [])
            if getattr(i, "type", None) == "function_call"
        ],
    )


def list_models() -> list[str]:
    """Model ids the key can see. Used once, to resolve a dated snapshot
    before the full run."""
    return sorted(m.id for m in _client().models.list())


def _rid(exc: Exception) -> str | None:
    return getattr(exc, "request_id", None)
