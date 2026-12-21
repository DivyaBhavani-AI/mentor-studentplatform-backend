import asyncio
import os
from typing import cast

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
import jwt
from jwt import PyJWKClient
from pydantic import BaseModel
from supabase import create_client
from starlette.concurrency import run_in_threadpool

load_dotenv()

SUPABASE_URL = os.environ["SUPABASE_URL"]
SUPABASE_SERVICE_ROLE_KEY = os.environ["SUPABASE_SERVICE_ROLE_KEY"]
FRONTEND_URL = os.environ.get("FRONTEND_URL", "http://localhost:3000")
ALLOWED_ORIGINS = (
    FRONTEND_URL,
    "http://localhost:3000",
    "http://127.0.0.1:3000",
)

supabase_admin = create_client(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)
jwks_client = PyJWKClient(f"{SUPABASE_URL}/auth/v1/.well-known/jwks.json", cache_keys=True)

api = FastAPI(title="Mentor-Studentapp")


api.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://mentor-studentplatform-frontend.vercel.app",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

video_rooms: dict[str, dict[str, set[WebSocket]]] = {}
video_rooms_lock = asyncio.Lock()


def get_current_user_claims(authorization: str | None = Header(default=None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")

    token = authorization.removeprefix("Bearer ").strip()
    try:
        header = jwt.get_unverified_header(token)
        alg = header.get("alg")
        if alg not in ("ES256", "RS256"):
            raise HTTPException(status_code=401, detail="Unsupported token algorithm")

        signing_key = jwks_client.get_signing_key_from_jwt(token).key
        payload = cast(
            dict,
            jwt.decode(
                token,
                signing_key,
                algorithms=[alg],
                audience="authenticated",
                options={"require": ["exp", "sub"]},
            ),
        )
        if not isinstance(payload, dict):
            raise HTTPException(status_code=401, detail="Invalid token payload")
        return payload
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail=f"Invalid or expired token: {exc}")


class CreateSessionRequest(BaseModel):
    other_user_id: str
    status: str = "scheduled"


class SessionActionRequest(BaseModel):
    session_id: str


def get_session(session_id: str) -> dict:
    if not session_id.isdecimal():
        raise HTTPException(
            status_code=404, detail="Session ID must be a numeric session ID"
        )

    res = (
        supabase_admin.table("session")
        .select("*")
        .eq("id", int(session_id))
        .limit(1)
        .execute()
    )
    if not res.data:
        raise HTTPException(status_code=404, detail="Session not found")
    return cast(dict, res.data[0])


def ensure_participant(session_row: dict, user_id: str) -> None:
    if user_id not in (session_row.get("mentor_id"), session_row.get("student_id")):
        raise HTTPException(status_code=403, detail="You are not a participant in this session")


@api.get("/api/me")
def read_current_user(claims: dict = Depends(get_current_user_claims)):
    user_id = claims["sub"]
    email = claims.get("email")

    res = (
        supabase_admin.table("User")
        .select('id, email, role')
        .eq("id", user_id)
        .execute()
    )
    if res.data:
        user = cast(dict, res.data[0])
        return {
            "id": user["id"],
            "email": user["email"],
            "role": user["role"],
        }

    role = claims.get("user_metadata", {}).get("role", "student")
    insert_res = (
        supabase_admin.table("User")
        .insert({"id": user_id, "email": email, "role": role})
        .execute()
    )
    if not insert_res.data:
        raise HTTPException(status_code=500, detail="Failed to create user profile")

    user = cast(dict, insert_res.data[0])
    return {
        "id": user["id"],
        "email": user["email"],
        "role": user["role"],
    }


@api.get("/api/sessions")
def list_sessions(claims: dict = Depends(get_current_user_claims)):
    user_id = claims["sub"]
    res = (
        supabase_admin.table("session")
        .select("*")
        .or_(f"mentor_id.eq.{user_id},student_id.eq.{user_id}")
        .execute()
    )
    return {"sessions": res.data}


@api.get("/api/users/participants")
def list_available_participants(claims: dict = Depends(get_current_user_claims)):
    user_id = claims["sub"]
    current_user_res = (
        supabase_admin.table("User")
        .select("id, role")
        .eq("id", user_id)
        .execute()
    )
    if not current_user_res.data:
        raise HTTPException(status_code=404, detail="Your user profile was not found")

    current_role = cast(dict, current_user_res.data[0]).get("role")
    if current_role not in ("mentor", "student"):
        raise HTTPException(
            status_code=400, detail="Your profile must have a mentor or student role"
        )

    expected_role = "student" if current_role == "mentor" else "mentor"
    participants_res = (
        supabase_admin.table("User")
        .select("id, email, role")
        .eq("role", expected_role)
        .neq("id", user_id)
        .execute()
    )
    return {"participants": participants_res.data or []}


@api.post("/api/sessions/create", status_code=201)
def create_session(
    payload: CreateSessionRequest,
    claims: dict = Depends(get_current_user_claims),
):
    user_id = claims["sub"]

    current_user_res = (
        supabase_admin.table("User")
        .select("id, role")
        .eq("id", user_id)
        .execute()
    )
    if not current_user_res.data:
        raise HTTPException(status_code=404, detail="Your user profile was not found")

    current_role = cast(dict, current_user_res.data[0]).get("role")
    if current_role not in ("mentor", "student"):
        raise HTTPException(
            status_code=400, detail="Your profile must have a mentor or student role"
        )

    if payload.other_user_id == user_id:
        raise HTTPException(status_code=400, detail="Choose a different participant")

    other_user_res = (
        supabase_admin.table("User")
        .select("id, role")
        .eq("id", payload.other_user_id)
        .execute()
    )
    if not other_user_res.data:
        raise HTTPException(status_code=404, detail="The other participant was not found")

    other_user = cast(dict, other_user_res.data[0])
    expected_role = "student" if current_role == "mentor" else "mentor"
    if other_user.get("role") != expected_role:
        raise HTTPException(
            status_code=400,
            detail=f"The other participant must have the {expected_role} role",
        )

    mentor_id = user_id if current_role == "mentor" else other_user["id"]
    student_id = other_user["id"] if current_role == "mentor" else user_id

    res = (
        supabase_admin.table("session")
        .insert(
            {
                "mentor_id": mentor_id,
                "student_id": student_id,
                "status": payload.status,
            }
        )
        .execute()
    )
    if not res.data:
        raise HTTPException(status_code=500, detail="Failed to create session record")

    return {"session": res.data[0]}


@api.post("/api/session/join")
def join_session(
    payload: SessionActionRequest,
    claims: dict = Depends(get_current_user_claims),
):
    user_id = claims["sub"]
    session_row = get_session(payload.session_id)
    ensure_participant(session_row, user_id)

    if session_row.get("status") == "ended":
        raise HTTPException(status_code=400, detail="Cannot join an ended session")

    updated = (
        supabase_admin.table("session")
        .update({"status": "active"})
        .eq("id", payload.session_id)
        .execute()
    )
    if not updated.data:
        raise HTTPException(status_code=500, detail="Failed to join session")

    return {"session": updated.data[0]}


@api.post("/api/session/end")
def end_session(
    payload: SessionActionRequest,
    claims: dict = Depends(get_current_user_claims),
):
    user_id = claims["sub"]
    session_row = get_session(payload.session_id)
    ensure_participant(session_row, user_id)

    updated = (
        supabase_admin.table("session")
        .update({"status": "ended"})
        .eq("id", payload.session_id)
        .execute()
    )
    if not updated.data:
        raise HTTPException(status_code=500, detail="Failed to end session")

    return {"session": updated.data[0]}


@api.get("/api/session/{session_id}")
def read_session(
    session_id: str,
    claims: dict = Depends(get_current_user_claims),
):
    user_id = claims["sub"]
    session_row = get_session(session_id)
    ensure_participant(session_row, user_id)
    return {"session": session_row}


@api.websocket("/api/session/{session_id}/video")
async def video_signaling(websocket: WebSocket, session_id: str):
    origin = websocket.headers.get("origin")
    if origin not in ALLOWED_ORIGINS:
        await websocket.close(code=1008)
        return

    await websocket.accept()
    joined = False
    user_id: str | None = None

    try:
        try:
            auth_message = await asyncio.wait_for(websocket.receive_json(), timeout=10)
        except asyncio.TimeoutError:
            await websocket.close(code=1008, reason="Authentication timed out")
            return

        if (
            not isinstance(auth_message, dict)
            or auth_message.get("type") != "auth"
            or not isinstance(auth_message.get("token"), str)
        ):
            await websocket.send_json({"type": "error", "message": "Authentication required"})
            await websocket.close(code=1008)
            return

        try:
            claims = await run_in_threadpool(
                get_current_user_claims, f"Bearer {auth_message['token']}"
            )
            session_row = await run_in_threadpool(get_session, session_id)
            user_id = claims.get("sub")
            if not isinstance(user_id, str):
                raise HTTPException(status_code=401, detail="Invalid user identity")
            ensure_participant(session_row, user_id)
        except HTTPException as exc:
            await websocket.send_json({"type": "error", "message": exc.detail})
            await websocket.close(code=1008)
            return

        async with video_rooms_lock:
            room = video_rooms.setdefault(session_id, {})
            peers = [peer_id for peer_id in room if peer_id != user_id]
            room.setdefault(user_id, set()).add(websocket)
            peer_sockets = [
                peer_socket
                for peer_id in peers
                for peer_socket in room[peer_id]
            ]
        joined = True

        await websocket.send_json(
            {"type": "ready", "userId": user_id, "peers": peers}
        )
        for peer_socket in peer_sockets:
            await peer_socket.send_json({"type": "peer-joined", "peerId": user_id})

        while True:
            message = await websocket.receive_json()
            if not isinstance(message, dict) or message.get("type") != "signal":
                continue

            target_id = message.get("to")
            signal = message.get("signal")
            if (
                not isinstance(target_id, str)
                or target_id == user_id
                or not isinstance(signal, dict)
                or signal.get("type") not in ("offer", "answer", "ice-candidate")
            ):
                continue

            async with video_rooms_lock:
                recipients = list(
                    video_rooms.get(session_id, {}).get(target_id, set())
                )
            for recipient in recipients:
                await recipient.send_json(
                    {"type": "signal", "from": user_id, "signal": signal}
                )
    except WebSocketDisconnect:
        pass
    finally:
        if joined and user_id is not None:
            async with video_rooms_lock:
                room = video_rooms.get(session_id, {})
                connections = room.get(user_id, set())
                connections.discard(websocket)
                if not connections:
                    room.pop(user_id, None)
                    peer_sockets = [
                        peer_socket
                        for peer_connections in room.values()
                        for peer_socket in peer_connections
                    ]
                else:
                    peer_sockets = []
                if not room:
                    video_rooms.pop(session_id, None)

            for peer_socket in peer_sockets:
                await peer_socket.send_json({"type": "peer-left", "peerId": user_id})


