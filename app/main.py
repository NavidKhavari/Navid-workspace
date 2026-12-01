import os
import secrets

from typing import Optional
from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

app = FastAPI(
    title="TeamFlow Workspace API",
    description="API for managing projects, team members and reports",
    version="1.0.0"
)

# Authentication configuration
configured_users = [
    ("ADMIN_TOKEN", "Admin"),
    ("MANAGER_TOKEN", "Manager"),
    ("MEMBER_TOKEN", "Member")
]

users = {}

for key, role in configured_users:
    token = os.getenv(key)

    if token:
        if token in users:
            raise RuntimeError("Duplicate authentication tokens")
        users[token] = role

bearer_scheme = HTTPBearer(auto_error=False)


def get_current_role(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme)
):
    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Authentication required"
        )

    token = credentials.credentials

    role = None
    for stored_token, stored_role in users.items():
        if secrets.compare_digest(token, stored_token):
            role = stored_role
            break

    if role is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid token"
        )

    return role


def require_roles(*allowed_roles):
    def role_checker(role: str = Depends(get_current_role)):
        if role not in allowed_roles:
            raise HTTPException(
                status_code=403,
                detail="Access denied"
            )
        return role

    return role_checker


projects = [
    {"id": 1, "name": "Website Redesign", "status": "In Progress"},
    {"id": 2, "name": "Mobile Application", "status": "Planning"}
]

members = [
    {"id": 1, "name": "Ali", "role": "Project Manager"},
    {"id": 2, "name": "Developer", "role": "Software Engineer"}
]


@app.get("/")
def home():
    return {"message": "Welcome to TeamFlow Workspace API"}


@app.get("/api/projects")
def get_projects(
    role: str = Depends(require_roles("Admin", "Manager", "Member"))
):
    return {"projects": projects}


@app.get("/api/projects/{project_id}")
def get_project(
    project_id: int,
    role: str = Depends(require_roles("Admin", "Manager", "Member"))
):
    for project in projects:
        if project["id"] == project_id:
            return project

    raise HTTPException(status_code=404, detail="Project not found")


@app.get("/api/members")
def get_members(
    role: str = Depends(require_roles("Admin", "Manager"))
):
    return {"members": members}


@app.get("/api/reports")
def get_reports(
    role: str = Depends(require_roles("Admin", "Manager"))
):
    return {
        "total_projects": len(projects),
        "total_members": len(members),
        "in_progress": sum(
            1 for project in projects
            if project["status"] == "In Progress"
        )
    }
