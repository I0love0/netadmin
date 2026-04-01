from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from db import init_db
from audit import AuditMiddleware
from routers import hosts, scan, ssh, certs, traffic, subnets, network, osint, users, audit

limiter = Limiter(key_func=get_remote_address, default_limits=["200/minute"])

@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield

app = FastAPI(title="NetAdmin API", version="3.0.0", lifespan=lifespan)

# Rate limiting
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Audit middleware (after CORS so headers are already present)
app.add_middleware(AuditMiddleware)

app.include_router(hosts.router,   prefix="/api/hosts",    tags=["hosts"])
app.include_router(scan.router,    prefix="/api/scan",     tags=["scan"])
app.include_router(ssh.router,     prefix="/ws/ssh",       tags=["ssh"])
app.include_router(certs.router,   prefix="/api/certs",    tags=["certs"])
app.include_router(traffic.router, prefix="/api/traffic",  tags=["traffic"])
app.include_router(traffic.router, prefix="/ws/traffic",   tags=["traffic-ws"], include_in_schema=False)
app.include_router(subnets.router, prefix="/api/subnets",  tags=["subnets"])
app.include_router(network.router, prefix="/api/network",  tags=["network"])
app.include_router(osint.router,   prefix="/api/osint",    tags=["osint"])
app.include_router(users.router,   prefix="/api/users",    tags=["users"])
app.include_router(audit.router,   prefix="/api/audit",    tags=["audit"])

@app.get("/api/health")
async def health():
    return {"status": "ok", "version": "3.0.0"}
