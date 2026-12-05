
# Advanced Process Manager

An Advanced Process Manager is a Python-based desktop application developed using Tkinter and Psutil. It provides a graphical interface to monitor, manage, and analyze running system processes.

The application also demonstrates important Operating System concepts, including CPU scheduling algorithms, process management, resource monitoring, and basic process security analysis.

## Features

### 1. Process Management 
- View running system processes.
- Display Process ID (PID), process name, CPU usage, memory consumption, status, uptime, and username.
- Start applications using their names or executable paths.
- Terminate selected processes.
- Suspend and resume processes.
- Change process priority.
- View detailed process information.

### 2. System Resource Monitoring
- Monitor real-time CPU utilization.
- Track RAM consumption.
- Display the total number of detected user processes.
- Visual progress bars for CPU and RAM usage.
- Alerts for high resource consumption.
- Automatic process refreshing.

### 3. Process Search and Filtering
- Search processes using PID or process name.
- Filter processes based on their status.
- Filter processes based on usernames.
- Clear filters and refresh the process list.

### 4. CPU Scheduling Simulation

The application implements four major CPU scheduling algorithms:

- **First Come First Serve (FCFS):** Processes execute according to their arrival time.
- **Shortest Job First (SJF):** The process with the shortest burst time is selected from the ready queue.
- **Priority Scheduling:** Processes are selected according to their priority.
- **Round Robin (RR):** Each process receives CPU time according to a predefined time quantum.

The scheduler calculates:
- Waiting Time
- Turnaround Time
- Average Waiting Time
- Average Turnaround Time
- Process Execution Timeline

It also generates a graphical Gantt chart to visualize process execution.

### 5. Security Analysis
- Collect system process information.
- Analyze parent-child process relationships.
- Detect predefined suspicious process combinations.
- Identify processes with unusual resource consumption.
- Detect zombie and orphan processes.
- Generate process security reports.

Security reports are exported in JSON and CSV formats.

### 6. Additional Features
- User login interface.
- Password visibility toggle.
- Process watchlist.
- Recent activity logs.
- Export process information into CSV.
- Automatic dashboard updates.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Tkinter | Desktop graphical interface |
| Psutil | Process and system monitoring |
| Matplotlib | Gantt chart visualization |
| Threading | Background process operations |
| CSV | Exporting process reports |
| JSON | Security report generation |
| Logging | Recording application activities |

## Installation and Setup

### Prerequisites
- Python 3.10 or above
- pip package manager

### Step 1: Clone the Repository

```bash
git clone YOUR_REPOSITORY_URL
```

### Step 2: Navigate to the Project Directory

```bash
cd Advanced-Process-Manager
```

### Step 3: Install Required Libraries

```bash
pip install psutil matplotlib
```

For Windows users who want actual visible-window PID detection, install:

```bash
pip install pywin32
```

### Step 4: Run the Application

```bash
python main.py
```

## Login Credentials

The current demonstration login credentials are:

- **Username:** admin
- **Password:** password

Note: These are hardcoded demonstration credentials, not production authentication.

## CPU Scheduling Example

You can manually enter process information:

| Process | Arrival Time | Burst Time | Priority |
|---|---:|---:|---:|
| P1 | 0 | 5 | 2 |
| P2 | 1 | 3 | 1 |
| P3 | 2 | 4 | 3 |
| P4 | 3 | 2 | 2 |

Select a scheduling algorithm to calculate waiting time, turnaround time, and visualize the execution timeline.

## Project Structure

```text
Advanced-Process-Manager/
│
├── main.py
├── process_manager.log
├── README.md
│
├── os_security_snapshot_*.json
└── os_security_snapshot_*.csv
```

## Operating System Concepts Implemented

This project demonstrates practical implementation of:

- Process Management
- Process Scheduling
- CPU Scheduling Algorithms
- Process States
- Context Switching Concepts
- CPU and Memory Management
- Process Synchronization Concepts
- Parent-Child Process Relationships
- System Monitoring
- Basic Security and Anomaly Detection

## Future Improvements

- Implement deadlock detection using resource allocation graphs.
- Add process tree visualization.
- Improve security analysis using advanced anomaly detection.
- Add user authentication with secure password hashing.
- Implement process monitoring graphs over time.
- Add cross-platform process management support.

## Disclaimer

This project is developed for educational purposes to demonstrate Operating System concepts and system process management.

Process termination, suspension, and priority modification can affect system stability. Use these features carefully.

## Author

**Ankit Singh**

MCA Student | Aspiring Software Engineer

GitHub: https://github.com/ankitsingh2004

---

If you find this project useful, consider giving the repository a star!
