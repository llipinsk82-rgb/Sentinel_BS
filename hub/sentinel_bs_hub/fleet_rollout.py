"""One owner-authorized, persistent, sequential OTA rollout using existing jobs."""
from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
import json
import logging
import re
from uuid import uuid4

from sentinel_bs_shared.lifecycle import LifecycleDownloadV1
from sentinel_bs_shared.release_runtime import running_release_id
from sentinel_bs_shared.windows_package import read_windows_package
from .jobs import FINAL_JOB_STATUSES
from .panel.agent_downloads import DEFAULT_ROOT, load_packages, staged_linux_archive_sha256
from .update_verification import verify_update

_LOG=logging.getLogger(__name__)
DWELL=timedelta(seconds=30)
FRESH=timedelta(seconds=60)


class RolloutError(ValueError):
    pass


class FleetRollout:
    def __init__(self,storage,registry,jobs,lifecycle,tickets, *,
                 package_loader=None,release_fn=None,now_fn=None):
        self.storage,self.registry,self.jobs=storage,registry,jobs
        self.lifecycle,self.tickets=lifecycle,tickets
        self.packages=package_loader or (lambda:load_packages(DEFAULT_ROOT))
        self.release=release_fn or running_release_id
        self.now=now_fn or (lambda:datetime.now(UTC))
        self._step_lock=asyncio.Lock()
        with storage.connect() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS fleet_rollouts (
                plan_id TEXT PRIMARY KEY, release_id TEXT NOT NULL, actor TEXT NOT NULL,
                created_at TEXT NOT NULL, status TEXT NOT NULL, hosts_json TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '')""")

    @staticmethod
    def _decode(row):
        if row is None:
            return None
        plan=dict(row)
        plan["hosts"]=json.loads(plan.pop("hosts_json"))
        return plan

    def latest(self):
        with self.storage.connect() as conn:
            return self._decode(conn.execute("SELECT * FROM fleet_rollouts ORDER BY rowid DESC LIMIT 1").fetchone())

    def active(self):
        with self.storage.connect() as conn:
            return self._decode(conn.execute("SELECT * FROM fleet_rollouts WHERE status='running' ORDER BY rowid DESC LIMIT 1").fetchone())

    def _eligible_host(self,host,target,packages,*,check_jobs=True):
        if host.get("status")!="online" or "lifecycle_update" not in (host.get("capabilities") or []):
            return None
        updated=host.get("telemetry_updated_at")
        now=self.now()
        if not isinstance(updated,datetime) or not now-FRESH < updated <= now:
            return None
        telemetry=host.get("telemetry")
        if not isinstance(telemetry,dict):
            return None
        old=telemetry.get("release_id")
        if not isinstance(old,str) or not re.fullmatch("[0-9a-f]{40}",old) or old==target:
            return None
        platform=self.lifecycle.download_platform(host["host_id"])
        if platform not in {"linux","windows"} or (platform=="windows")!=(telemetry.get("os_name")=="Windows"):
            return None
        package=packages.get(platform)
        if package is None or package.release_id!=target:
            return None
        if check_jobs:
            previous=self.jobs.latest_lifecycle_update(host["host_id"])
            if previous is not None:
                if previous.status not in FINAL_JOB_STATUSES:
                    return None
                state=verify_update(host,previous,now=now)
                if state.target==target and state.state in {"awaiting","unconfirmed","not_current"}:
                    return None
        return platform

    def eligible(self):
        target=self.release()
        if not target:
            return []
        packages=self.packages()
        result=[]
        for host in self.registry.public_hosts():
            platform=self._eligible_host(host,target,packages)
            if platform:
                result.append({"host_id":host["host_id"],"name":host.get("label") or host.get("hostname") or host["host_id"],
                               "platform":platform,"release":host["telemetry"]["release_id"],
                               "package_sha256":packages[platform].sha256,"origin":packages[platform].origin})
        return sorted(result,key=lambda x:x["name"].casefold())

    def start(self,*,target,selected,canary,actor,all_eligible=False):
        if not target or target!=self.release():
            raise RolloutError("release changed")
        eligible={h["host_id"]:h for h in self.eligible()}
        if all_eligible:
            selected=list(eligible)
        if not selected or len(selected)>100 or len(set(selected))!=len(selected) or not set(selected)<=eligible.keys() or canary not in selected:
            raise RolloutError("select eligible hosts and an explicit canary")
        order=[canary]+[h for h in selected if h!=canary]
        entries=[{"host_id":h,"platform":eligible[h]["platform"],"phase":"waiting",
                  "job_id":None,"first_verified":None,"first_telemetry":None,
                  "package_sha256":eligible[h]["package_sha256"],"origin":eligible[h]["origin"]} for h in order]
        plan_id=uuid4().hex
        with self.storage.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("SELECT 1 FROM fleet_rollouts WHERE status='running'").fetchone():
                raise RolloutError("another rollout is active")
            conn.execute("INSERT INTO fleet_rollouts VALUES (?,?,?,?,?,?,?)",
                         (plan_id,target,actor,self.now().isoformat(),"running",json.dumps(entries),""))
        return plan_id

    def stop(self,plan_id,reason="Stopped by owner"):
        with self.storage.connect() as conn:
            return conn.execute("UPDATE fleet_rollouts SET status='stopped',reason=? WHERE plan_id=? AND status='running'",
                                (reason,plan_id)).rowcount==1

    def _save(self,plan,*,status="running",reason=""):
        with self.storage.connect() as conn:
            return conn.execute("UPDATE fleet_rollouts SET hosts_json=?,status=?,reason=? WHERE plan_id=? AND status='running'",
                                (json.dumps(plan["hosts"]),status,reason,plan["plan_id"])).rowcount==1

    async def step(self):
        async with self._step_lock:
            plan=self.active()
            if plan is None:
                return
            target=plan["release_id"]
            if target!=self.release():
                self._save(plan,status="stopped",reason="Published release changed")
                return
            index=next((i for i,e in enumerate(plan["hosts"]) if e["phase"]!="verified"),None)
            if index is None:
                self._save(plan,status="completed")
                return
            entry=plan["hosts"][index]
            host_id=entry["host_id"]
            key=f"fleet-{plan['plan_id']}-{index}"
            hosts={h["host_id"]:h for h in self.registry.public_hosts()}
            for done in plan["hosts"][:index]:
                checked=hosts.get(done["host_id"])
                previous=self.jobs.get(done["job_id"])
                if not checked or verify_update(checked,previous,now=self.now()).state!="verified":
                    self._save(plan,status="stopped",reason="Previously verified host is no longer healthy")
                    return
            host=hosts.get(host_id)
            job=self.jobs.get(entry["job_id"]) if entry["job_id"] else None
            if entry["job_id"] and job is None:
                self._save(plan,status="stopped",reason="Update job disappeared")
                return
            if job is None and entry["phase"]=="dispatching":
                job=self.jobs.store.lifecycle_attempt(host_id,plan["actor"],key)
            if job is None:
                packages=self.packages()
                if not host or self._eligible_host(host,target,packages)!=entry["platform"]:
                    self._save(plan,status="stopped",reason="Next host no longer eligible")
                    return
                package=packages[entry["platform"]]
                if package.sha256!=entry["package_sha256"] or package.origin!=entry["origin"]:
                    self._save(plan,status="stopped",reason="Published package changed")
                    return
                entry["phase"]="dispatching"
                if not self._save(plan):
                    return
                try:
                    if entry["platform"]=="windows":
                        raw,_=await asyncio.to_thread(read_windows_package,package.path,package.sha256)
                    else:
                        raw=await asyncio.to_thread(staged_linux_archive_sha256,package)
                    # Refuse dispatch if the owner stopped the plan during hashing.
                    active=self.active()
                    if active is None or active["plan_id"]!=plan["plan_id"]:
                        return
                    if self.release()!=target or self.packages().get(entry["platform"])!=package:
                        raise RolloutError("published package changed")
                    grant=LifecycleDownloadV1(origin=package.origin,package_sha256=package.sha256,
                                              ticket=self.tickets.issue(package))
                    job=await self.lifecycle.update_host(host_id,release_id=target,archive_sha256=raw,
                        actor=plan["actor"],download=grant,attempt_key=key)
                except Exception as exc:
                    self._save(plan,status="stopped",reason="Update dispatch failed: "+type(exc).__name__)
                    return
            if job.host_id!=host_id or job.args_summary.get("release_id")!=target:
                self._save(plan,status="stopped",reason="Update job does not match plan")
                return
            entry["job_id"]=job.job_id
            entry["phase"]="updating"
            now=self.now()
            if not host:
                self._save(plan,status="stopped",reason="Host disappeared")
                return
            verification=verify_update(host,job,now=now)
            if verification.state=="failed":
                self._save(plan,status="stopped",reason="Update job failed")
                return
            if verification.state=="verified":
                stamp=host["telemetry_updated_at"]
                if entry["first_verified"] is None:
                    entry["first_verified"]=now.isoformat()
                    entry["first_telemetry"]=stamp.isoformat()
                elif (now-datetime.fromisoformat(entry["first_verified"])>=DWELL and
                        stamp>datetime.fromisoformat(entry["first_telemetry"])):
                    entry["phase"]="verified"
                self._save(plan,status="completed" if all(e["phase"]=="verified" for e in plan["hosts"]) else "running")
                return
            grace=timedelta(seconds=540 if entry["platform"]=="windows" else 120)
            if (entry["first_verified"] is not None or
                (job.status in FINAL_JOB_STATUSES and now-job.updated_at>=grace) or
                (job.status not in FINAL_JOB_STATUSES and now-job.created_at>timedelta(seconds=job.timeout_seconds+60))):
                self._save(plan,status="stopped",reason="Target reconnect or health verification failed")
                return
            self._save(plan)

    async def run(self):
        await asyncio.sleep(60)
        while True:
            try:
                await self.step()
            except Exception as exc:
                _LOG.warning("Fleet rollout step failed: %s",type(exc).__name__)
                active=self.active()
                if active:
                    self.stop(active["plan_id"],"Internal verification failure")
            await asyncio.sleep(5)
