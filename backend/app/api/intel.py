import ipaddress
from fastapi import APIRouter, HTTPException
from backend.app.services.threat_intel import get_threat_intel

router = APIRouter(prefix="/intel", tags=["Threat Intelligence"])


@router.get("/{ip}")
def lookup_ip(ip: str):
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Not a valid IP address")
    return get_threat_intel(ip)
