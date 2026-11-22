"""helm_supervisor_daemon.py - Out-of-Process Policy Supervisor Daemon for Helm.

Runs as a dedicated, isolated process owning:
- Cryptographic INTENT V2 HMAC signing keys (never exposed to UI or worker address space)
- Privileged SupervisorActuator & complete mediation gates
- HMAC-SHA256 audit ledger custody
- Taint tracking state & out-of-band step-up verification
- Windows Named Pipe Server (\\\\.\\pipe\\helm_supervisor) with kernel-attested client validation
"""

import os
import sys
import time
import signal
import argparse
import logging

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import helm_supervisor

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [SupervisorDaemon] %(message)s"
)
logger = logging.getLogger("helm.supervisor_daemon")


class SupervisorDaemon:
    def __init__(self, pipe_name: str = r"\\.\pipe\helm_supervisor", ui_pid: Optional[int] = None):
        self.pipe_name = pipe_name
        self.supervisor = helm_supervisor.PolicySupervisor()
        if self.supervisor.state != helm_supervisor.STATE_LOCKED:
            self.supervisor.state = helm_supervisor.STATE_ARMED
        self._worker_hproc = None
        self._worker_job = None
        if ui_pid:
            self.supervisor.authorized_ui_pid = ui_pid
            try:
                import psutil
                self.supervisor.authorized_ui_ctime = psutil.Process(ui_pid).create_time()
            except Exception:
                pass
            self.supervisor.register_protected_pid(ui_pid)

            # Spawn AppContainer confined worker inside Job Object
            try:
                import helm_confinement
                server_h, client_h, _ = helm_confinement.make_ipc_pair()
                self._worker_server_h = server_h
                self._worker_client_h = client_h
                worker_script = os.path.join(BASE_DIR, "helm", "engine", "helm_worker.py")
                if not os.path.exists(worker_script):
                    worker_script = os.path.join(BASE_DIR, "helm_worker.py")
                hproc, w_pid, job = helm_confinement.spawn_confined_worker(
                    [worker_script, "--pipe", self.pipe_name],
                    client_h
                )
                self._worker_hproc = hproc
                self._worker_job = job
                self.supervisor.authorized_worker_pid = w_pid
                logger.info("Confined worker spawned successfully: PID %d", w_pid)
            except Exception as e:
                logger.warning("Could not spawn confined worker: %s", e)

        self.server = helm_supervisor.NamedPipeSupervisorServer(
            self.supervisor, pipe_name=self.pipe_name
        )
        self._running = False

    def start(self):
        logger.info("Starting out-of-process PolicySupervisor daemon on pipe %s (PID: %d)", self.pipe_name, os.getpid())
        self.server.start()
        self._running = True

    def stop(self):
        logger.info("Stopping PolicySupervisor daemon...")
        self._running = False
        if self._worker_job:
            try:
                import win32api
                win32api.CloseHandle(self._worker_job)
            except Exception:
                pass
        self.server.stop()
        self.supervisor.clean_shutdown()
        logger.info("PolicySupervisor daemon stopped cleanly.")

    def run_forever(self):
        self.start()
        try:
            while self._running:
                time.sleep(0.5)
        except KeyboardInterrupt:
            self.stop()


def main():
    parser = argparse.ArgumentParser(description="Helm Policy Supervisor Daemon")
    parser.add_argument("--pipe", default=r"\\.\pipe\helm_supervisor", help="Named pipe name")
    parser.add_argument("--ui-pid", type=int, default=None, help="Registered UI process PID")
    parsed = parser.parse_args()

    daemon = SupervisorDaemon(pipe_name=parsed.pipe, ui_pid=parsed.ui_pid)

    def _sig_handler(sig, frame):
        logger.info("Signal %s received; shutting down.", sig)
        daemon.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    daemon.run_forever()


if __name__ == "__main__":
    main()
