"""
Lock picking timer and leaderboard web app.
Todo: 
Add update existing player/lock time if better result,
Fix buzz, 
add support for mon2 and animation

By @MattiasBorg82
Initially created for the Onevinn sponsor booth at SecurityFest 2026 conference
"""
from flask import Flask, request, jsonify, render_template_string
from gpiozero import Button, LED, Buzzer
from datetime import datetime
import sqlite3
import time
import threading

DB_FILE = "leaderboard.db"

START_GPIO = 17
DOOR_GPIO = 27
RESET_GPIO = 22
BUZZER_GPIO = 24
ACTIVE_LED_GPIO = 25

app = Flask(__name__)

state_lock = threading.Lock()
timer_running = False
start_time = None
pending_result = None


def init_db():
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS scores (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            player TEXT NOT NULL,
            lock_name TEXT NOT NULL,
            seconds REAL NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def save_score(player, lock_name, seconds):
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO scores (player, lock_name, seconds, created_at) VALUES (?, ?, ?, ?)",
        (player, lock_name, seconds, datetime.now().isoformat(timespec="seconds"))
    )
    conn.commit()
    conn.close()

def buzz_success():
    def worker():
        buzzer.on()
        time.sleep(3)
        buzzer.off()

    threading.Thread(target=worker, daemon=True).start()



def get_scores():
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("""
        SELECT player, lock_name, seconds, created_at
        FROM scores
        ORDER BY seconds ASC
        LIMIT 20
    """)
    rows = cur.fetchall()
    conn.close()
    return rows


def start_timer():
    global timer_running, start_time, pending_result

    with state_lock:
        if timer_running:
            return

        timer_running = True
        start_time = time.monotonic()
        pending_result = None
        active_led.blink(on_time=0.25, off_time=0.25)
        print("Timer started")


def stop_timer():
    global timer_running, start_time, pending_result

    with state_lock:
        if not timer_running:
            return

        elapsed = time.monotonic() - start_time
        timer_running = False
        start_time = None
        pending_result = elapsed

        active_led.off()
        buzz_success()

        print("Door opened. Pending time: %.3f seconds" % elapsed)


def reset_timer():
    global timer_running, start_time, pending_result

    with state_lock:
        timer_running = False
        start_time = None
        pending_result = None
        active_led.off()
        buzzer.off()
        print("Timer reset")


start_button = Button(START_GPIO, pull_up=True, bounce_time=0.05)
door_sensor = Button(DOOR_GPIO, pull_up=True, bounce_time=0.05)
reset_button = Button(RESET_GPIO, pull_up=True, bounce_time=0.05)

start_button.when_pressed = start_timer
door_sensor.when_pressed = stop_timer
reset_button.when_pressed = reset_timer
buzzer = Buzzer(BUZZER_GPIO)
active_led = LED(ACTIVE_LED_GPIO)

buzzer.off()
active_led.off()


HTML = """
<!doctype html>
<html>
<head>
    <title>Lock Picking Leaderboard</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            background: #111;
            color: #eee;
            margin: 40px;
        }
        h1 {
            font-size: 42px;
        }
        .status {
            padding: 20px;
            border-radius: 12px;
            background: #222;
            margin-bottom: 20px;
            font-size: 24px;
        }
        .timer {
            font-size: 64px;
            font-weight: bold;
            margin-top: 10px;
        }
        .running {
            color: #ffcc00;
        }
        .ready {
            color: #66ff66;
        }
        .pending {
            color: #66ccff;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            background: #1b1b1b;
        }
        th, td {
            padding: 14px;
            border-bottom: 1px solid #333;
            text-align: left;
            font-size: 20px;
        }
        th {
            background: #333;
        }
        input {
            padding: 10px;
            font-size: 18px;
            margin-right: 10px;
        }
        button {
            padding: 10px 18px;
            font-size: 18px;
            cursor: pointer;
        }
        #saveBox {
            display: none;
            background: #222;
            padding: 20px;
            border-radius: 12px;
            margin-bottom: 20px;
        }
    </style>
</head>
<body>
    <h1>Lock Picking Competition</h1>

    <div class="status">
        <div id="statusText" class="ready">Ready</div>
        <div id="timer" class="timer">0.000 s</div>
    </div>

    <div id="saveBox">
        <h2>Save result</h2>
        <p>Final time: <b id="pendingTime"></b></p>
        <input id="player" placeholder="Player name">
        <input id="lockName" placeholder="Lock name" value="Default lock">
        <button onclick="saveResult()">Save score</button>
        <button onclick="resetTimer()">Discard</button>
    </div>

    <button onclick="startTimer()">Start</button>
    <button onclick="resetTimer()">Reset</button>

    <h2>Leaderboard</h2>
    <table>
        <thead>
            <tr>
                <th>#</th>
                <th>Player</th>
                <th>Lock</th>
                <th>Time</th>
                <th>Date</th>
            </tr>
        </thead>
        <tbody id="leaderboard"></tbody>
    </table>

<script>
let lastRunningState = false;

function formatSeconds(value) {
    return value.toFixed(3) + " s";
}

async function getState() {
    const response = await fetch("/api/state");
    const data = await response.json();

    const statusText = document.getElementById("statusText");
    const timer = document.getElementById("timer");
    const saveBox = document.getElementById("saveBox");
    const pendingTime = document.getElementById("pendingTime");

    if (data.timer_running) {
        statusText.textContent = "Timer running...";
        statusText.className = "running";
        timer.textContent = formatSeconds(data.elapsed);
        saveBox.style.display = "none";
    } else if (data.pending_result !== null) {
        statusText.textContent = "Open. Waiting for name.";
        statusText.className = "pending";
        timer.textContent = formatSeconds(data.pending_result);
        pendingTime.textContent = formatSeconds(data.pending_result);
        saveBox.style.display = "block";
    } else {
        statusText.textContent = "Ready";
        statusText.className = "ready";
        timer.textContent = "0.000 s";
        saveBox.style.display = "none";
    }

    const tbody = document.getElementById("leaderboard");
    tbody.innerHTML = "";

    data.scores.forEach((row, index) => {
        const tr = document.createElement("tr");
        tr.innerHTML =
            "<td>" + (index + 1) + "</td>" +
            "<td>" + escapeHtml(row.player) + "</td>" +
            "<td>" + escapeHtml(row.lock_name) + "</td>" +
            "<td>" + formatSeconds(row.seconds) + "</td>" +
            "<td>" + escapeHtml(row.created_at) + "</td>";
        tbody.appendChild(tr);
    });
}

async function startTimer() {
    await fetch("/api/start", { method: "POST" });
    await getState();
}

async function resetTimer() {
    await fetch("/api/reset", { method: "POST" });
    await getState();
}

async function saveResult() {
    const player = document.getElementById("player").value.trim();
    const lockName = document.getElementById("lockName").value.trim();

    if (!player) {
        alert("Enter player name first.");
        return;
    }

    await fetch("/api/save", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            player: player,
            lock_name: lockName || "Default lock"
        })
    });

    document.getElementById("player").value = "";
    await getState();
}

function escapeHtml(value) {
    return String(value)
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#039;");
}

setInterval(getState, 100);
getState();
</script>
</body>
</html>
"""


@app.route("/")
def index():
    return render_template_string(HTML)


@app.route("/api/state")
def api_state():
    with state_lock:
        elapsed = 0.0

        if timer_running and start_time is not None:
            elapsed = time.monotonic() - start_time

        scores = [
            {
                "player": row[0],
                "lock_name": row[1],
                "seconds": row[2],
                "created_at": row[3]
            }
            for row in get_scores()
        ]

        return jsonify({
            "timer_running": timer_running,
            "elapsed": elapsed,
            "pending_result": pending_result,
            "scores": scores
        })


@app.route("/api/start", methods=["POST"])
def api_start():
    start_timer()
    return jsonify({"ok": True})


@app.route("/api/reset", methods=["POST"])
def api_reset():
    reset_timer()
    return jsonify({"ok": True})


@app.route("/api/save", methods=["POST"])
def api_save():
    global pending_result

    data = request.get_json() or {}
    player = data.get("player", "").strip()
    lock_name = data.get("lock_name", "").strip()

    if not player:
        return jsonify({"ok": False, "error": "Missing player name"}), 400

    if not lock_name:
        lock_name = "Default lock"

    with state_lock:
        if pending_result is None:
            return jsonify({"ok": False, "error": "No pending result"}), 400

        save_score(player, lock_name, pending_result)
        pending_result = None

    return jsonify({"ok": True})


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=8080)