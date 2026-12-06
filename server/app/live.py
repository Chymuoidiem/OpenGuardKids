"""In-process live notification hub for lightweight SSE dashboard updates."""
import _ogk_rust

LiveHub = _ogk_rust.LiveHub


def publish_live(request, child_id: str | None) -> None:
    """Notify active SSE subscribers for child_id after a committed state change."""
    _ogk_rust.live_publish(request, child_id)
