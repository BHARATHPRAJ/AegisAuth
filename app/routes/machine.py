from fastapi import APIRouter, Depends

from app.m2m_auth import MachinePrincipal, require_machine_client

router = APIRouter()


@router.get("/api/private", tags=["machine API"])
async def private_resource(
    principal: MachinePrincipal = Depends(require_machine_client),
) -> dict[str, str]:
    return {"message": "Machine access granted", "client_id": principal.identity}
