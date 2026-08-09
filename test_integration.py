import time
import httpx
import subprocess
import sys
import threading
import os

# Ensure the backend uses test settings if needed, but default config is fine.

def run_tests():
    print("Starting backend server...")
    # Start the FastAPI server using uvicorn
    env = os.environ.copy()
    server_process = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", "8000"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True
    )

    def read_output(pipe):
        for line in pipe:
            pass # print("SERVER:", line.strip())

    threading.Thread(target=read_output, args=(server_process.stdout,), daemon=True).start()
    threading.Thread(target=read_output, args=(server_process.stderr,), daemon=True).start()

    base_url = "http://127.0.0.1:8000"
    
    # Wait for server to start
    print("Waiting for server to become ready...")
    for _ in range(10):
        try:
            r = httpx.get(f"{base_url}/docs")
            if r.status_code == 200:
                print("Server is ready.")
                break
        except Exception:
            pass
        time.sleep(1)
    else:
        print("Server failed to start.")
        server_process.kill()
        return

    try:
        # 1. Login
        print("\n--- 1. Testing Auth Login ---")
        login_res = httpx.post(
            f"{base_url}/api/auth/login",
            json={"username": "admin", "password": "optimus-admin-change-me"}
        )
        if login_res.status_code == 200:
            data = login_res.json()
            token = data["access_token"]
            print(f"Login successful! Role: {data['user']['role']}")
        else:
            print(f"Login failed: {login_res.status_code} {login_res.text}")
            return
        
        headers = {"Authorization": f"Bearer {token}"}

        # 2. Test Centrality
        print("\n--- 2. Testing Centrality Ranking ---")
        cent_res = httpx.get(f"{base_url}/api/graph/centrality", headers=headers)
        if cent_res.status_code == 200:
            ranking = cent_res.json().get("remediation_ranking", [])
            print(f"Got {len(ranking)} remediation targets.")
            for r in ranking[:3]:
                print(f"  - {r['label']} (Score: {r['remediation_score']:.2f})")
        else:
            print(f"Centrality failed: {cent_res.status_code} {cent_res.text}")

        # 3. Test Weighted Path
        print("\n--- 3. Testing Weighted Pathfinding ---")
        path_res = httpx.post(
            f"{base_url}/api/graph/path/weighted",
            json={
                "start_node": "n_ext_ip",
                "target_node": "s3_invoices"
            },
            headers=headers
        )
        if path_res.status_code == 200:
            path_data = path_res.json()
            print(f"Path reachable: {path_data['reachable']}")
            print(f"Total path cost: {path_data['total_cost']:.2f}")
            print(f"Hops (nodes): {len(path_data['path_nodes'])}")
        else:
            print(f"Weighted path failed: {path_res.status_code} {path_res.text}")

        # 4. Test BAS Validation
        print("\n--- 4. Testing BAS Validation (Simulation) ---")
        bas_req = {
            "path_id": "test-path-1",
            "start_node": "n_ext_ip",
            "target_node": "s3_invoices"
        }
        bas_res = httpx.post(f"{base_url}/api/bas/validate", json=bas_req, headers=headers)
        if bas_res.status_code == 200:
            group_id = bas_res.json()["task_group_id"]
            print(f"BAS Validation triggered successfully! Task Group ID: {group_id}")
            
            print(f"Waiting a few seconds for simulation to run...")
            time.sleep(3)
            
            status_res = httpx.get(f"{base_url}/api/bas/status/{group_id}", headers=headers)
            if status_res.status_code == 200:
                print(f"Simulation Status: {status_res.json()['status']}")
            else:
                print(f"Simulation Status failed: {status_res.status_code} {status_res.text}")
        else:
            print(f"BAS Validation failed: {bas_res.status_code} {bas_res.text}")
            
    finally:
        print("\nShutting down server...")
        server_process.kill()
        print("Tests complete.")

if __name__ == "__main__":
    run_tests()
