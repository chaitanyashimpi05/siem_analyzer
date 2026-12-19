import asyncio

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from backend.app.auth.deps import get_current_user, require_role
from backend.app.services.demo import (
    DEMO_PASSWORD, DEMO_SCENARIOS, DEMO_USERNAME, demo_enabled, demo_runner, reset_demo_data, reset_hours,
)

router = APIRouter(prefix="/demo", tags=["Demo"])


class SimulationRequest(BaseModel):
    scenario: str


def _require_demo():
    if not demo_enabled():
        raise HTTPException(status_code=404, detail="Demo mode is off.")


@router.get("")
def demo_info():
    """Public: whether this is the hosted demo, and the shared account if so."""
    if not demo_enabled():
        return {"enabled": False}
    return {
        "enabled": True,
        "username": DEMO_USERNAME,
        "password": DEMO_PASSWORD,
        "reset_hours": reset_hours(),
        "scenarios": [{"name": k, "description": v} for k, v in DEMO_SCENARIOS.items()],
    }


@router.get("/simulation", dependencies=[Depends(_require_demo), Depends(get_current_user)])
def simulation_status():
    return demo_runner.status()


@router.post("/simulation", dependencies=[Depends(_require_demo), Depends(get_current_user)])
async def start_simulation(body: SimulationRequest):
    if body.scenario not in DEMO_SCENARIOS:
        raise HTTPException(status_code=400, detail="Unknown scenario.")
    if not demo_runner.start(body.scenario, asyncio.get_running_loop()):
        raise HTTPException(status_code=409, detail="An attack is already running. Watch it, or try again when it ends.")
    return demo_runner.status()


@router.post("/reset", dependencies=[Depends(_require_demo), Depends(require_role(["Admin"]))])
async def reset_demo():
    return await asyncio.to_thread(reset_demo_data)
