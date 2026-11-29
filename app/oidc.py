import logging
from urllib.parse import urlencode, urlsplit

import httpx
from authlib.integrations.starlette_client import OAuth

from app.config import Settings

logger = logging.getLogger(__name__)
oauth = OAuth()


def oidc_enabled(config: Settings) -> bool:
    return bool(
        config.oidc_issuer_url
        and config.oidc_metadata_url
        and config.oidc_client_id
        and config.oidc_client_secret
    )


def register_oidc_client(registry: OAuth, config: Settings) -> None:
    registry.register(
        name="oidc",
        client_id=config.oidc_client_id,
        client_secret=config.oidc_client_secret,
        server_metadata_url=config.oidc_metadata_url,
        # Authlib only sends a PKCE challenge (and stores the verifier) when this is set.
        client_kwargs={"scope": "openid profile email", "code_challenge_method": "S256"},
    )


def post_logout_redirect_uri(config: Settings) -> str:
    if config.oidc_post_logout_redirect_uri:
        return config.oidc_post_logout_redirect_uri
    callback = urlsplit(config.oidc_redirect_uri)
    return f"{callback.scheme}://{callback.netloc}/"


async def end_session_url(config: Settings, id_token: str | None) -> str | None:
    client = oauth.create_client("oidc")
    if client is None or not id_token:
        return None
    try:
        metadata = await client.load_server_metadata()
    except httpx.HTTPError:
        logger.warning("auth.logout.provider_metadata_unavailable")
        return None
    endpoint = metadata.get("end_session_endpoint")
    if not endpoint:
        return None
    query = urlencode(
        {
            "id_token_hint": id_token,
            "client_id": config.oidc_client_id,
            "post_logout_redirect_uri": post_logout_redirect_uri(config),
        }
    )
    return f"{endpoint}?{query}"
