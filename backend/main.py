from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

from db import init_db
from routers import hosts, scan, ssh, certs, traffic, subnets, network, osint

@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield

app = FastAPI(title="NetAdmin API", version="2.1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(hosts.router,   prefix="/api/hosts",    tags=["hosts"])
app.include_router(scan.router,    prefix="/api/scan",     tags=["scan"])
app.include_router(ssh.router,     prefix="/ws/ssh",       tags=["ssh"])
app.include_router(certs.router,   prefix="/api/certs",    tags=["certs"])
app.include_router(traffic.router, prefix="/api/traffic",  tags=["traffic"])
app.include_router(traffic.router, prefix="/ws/traffic",   tags=["traffic-ws"], include_in_schema=False)
app.include_router(subnets.router, prefix="/api/subnets",  tags=["subnets"])
app.include_router(network.router, prefix="/api/network",  tags=["network"])
app.include_router(osint.router,   prefix="/api/osint",    tags=["osint"])

@app.get("/api/health")
async def health():
    return {"status": "ok", "version": "2.1.0"}
