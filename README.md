# File Integrity Monitoring System

A Python-based desktop application that monitors files and detects unauthorized or unexpected file changes using **SHA-256 cryptographic hashing**.

The application allows users to select a folder, create an initial file baseline, and periodically scan the folder and its subdirectories. It detects file creation, modification, and deletion, records events in an audit log, and optionally sends email notifications through Gmail SMTP.

## 1. Project Overview

File Integrity Monitoring (FIM) is a cybersecurity technique used to identify unexpected changes to important files.

This project implements a simple desktop-based FIM solution that:

- Creates an initial baseline of files in a selected directory.
- Calculates SHA-256 hashes to verify file content integrity.
- Recursively monitors files in nested subdirectories.
- Detects file creation, modification, and deletion.
- Records detected changes in persistent audit logs.
- Sends optional email alerts when file changes are detected.

## 2. Features

### File Integrity Monitoring
- Select a folder using the Browse option.
- Create an initial baseline of the selected folder.
- Scan files recursively, including nested subdirectories.
- Calculate SHA-256 hashes for file contents.
- Compare current file hashes with the previous baseline.

### File Change Detection

The application identifies three types of file events:

| Event | Description |
|---|---|
| FILE_CREATED | Detects newly created files. |
| FILE_MODIFIED | Detects changes in file contents using SHA-256 hashes. |
| FILE_DELETED | Detects files that have been removed. |

Files are identified using their relative paths, so files with identical names in different subfolders are tracked separately.

### Periodic Monitoring
- Performs periodic folder scans.
- Default monitoring interval is 5 seconds.
- Allows users to configure the monitoring interval.
- Uses a background thread to keep the GUI responsive.

### Audit Logging
- Records detected file events with timestamps.
- Stores logs in `logs/audit.log`.
- Maintains audit history between application restarts.
- Provides an in-app audit log viewer.

### Email Alerts
- Supports optional Gmail SMTP notifications.
- Sends alerts when file creation, modification, or deletion is detected.
- Includes event type, file name, file path, and timestamp in notifications.
- Provides a Send Test Email option to verify email configuration.
- Does not send file contents through email.

### Desktop GUI
- Built using CustomTkinter.
- Displays monitoring status and file statistics.
- Shows recent detected events.
- Provides controls to start and stop monitoring.
- Uses a vertically scrollable interface.

## 3. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| CustomTkinter | Desktop graphical user interface |
| SHA-256 | Cryptographic file integrity verification |
| hashlib | Hash calculation |
| pathlib | File and directory handling |
| threading | Background monitoring and email operations |
| logging | Persistent audit logging |
| smtplib | Gmail SMTP email notifications |
| python-dotenv | Loading email configuration from environment files |
| unittest | Automated testing |

## 4. Project Structure

```text
File-Integrity-Monitor/
│
├── main.py                 # Desktop GUI and monitoring workflow
├── monitor.py              # Recursive scanning and SHA-256 detection
├── email_alert.py          # Gmail SMTP email notifications
├── audit_logger.py         # Audit log management
├── config.py               # Application configuration
│
├── logs/
│   ├── .gitkeep
│   └── audit.log            # Persistent event history
│
├── tests/
│   └── test_monitor.py      # Automated unit tests
│
├── screenshots/             # Project screenshots
│
├── .env.example             # Email configuration template
├── .gitignore
├── requirements.txt
└── README.md
```

## 5. Installation

### Prerequisites

- Python 3.9 or later
- pip package manager
- Internet connection for Gmail email notifications

### Step 1: Clone the Repository

```bash
git clone <your-repository-url>
cd File-Integrity-Monitor
```

### Step 2: Create a Virtual Environment

**Windows:**

```powershell
python -m venv venv
```

Activate it:

```powershell
.\venv\Scripts\Activate.ps1
```

If PowerShell blocks script execution, run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
```

Then activate the virtual environment again.

### Step 3: Install Dependencies

```bash
pip install -r requirements.txt
```

## 6. Running the Application

Start the application using:

```bash
python main.py
```

The File Integrity Monitor desktop window will open.

## 7. How to Use the Application

1. Open the application.
2. Click **Browse** and select the folder you want to monitor.
3. Set the monitoring interval. The default is 5 seconds.
4. Click **Start Monitoring**.
5. The application creates an initial baseline of the selected folder and its subdirectories.
6. Create, modify, or delete files inside the monitored folder.
7. View detected events in the Recent Events section.
8. Open **View Audit Logs** to see the recorded event history.
9. Click **Stop Monitoring** when finished.

The initial baseline is treated as the starting state. Existing files are not reported as newly created when the baseline is established.

## 8. Email Alert Configuration

The application supports optional email notifications using Gmail SMTP.

### Gmail Configuration

1. Open your Google Account.
2. Enable 2-Step Verification.
3. Generate a Gmail App Password.
4. Open the Email Alerts section in the application.
5. Enter the following details:

| Field | Description |
|---|---|
| Sender | Gmail address used to send alerts |
| Receiver | Email address that receives alerts |
| SMTP Server | smtp.gmail.com |
| SMTP Port | 587 |
| App Password | Gmail App Password |

6. Click **Send Test Email** to verify the configuration.
7. Enable **Enable Email Alerts**.
8. Modify, create, or delete a file in the monitored folder.
9. Check the receiver's inbox for the notification.

**Important:**
- Use a Gmail App Password, not your regular Gmail password.
- Never upload your actual email password or App Password to GitHub.
- Email notifications contain event metadata only, not file contents.
- Email sending failures are recorded in the audit log without exposing passwords.

### Environment Variable Configuration (Optional)

You can also configure email settings through a local `.env` file.

Create a copy of `.env.example` and rename it to `.env`.

Example:

```env
EMAIL_SENDER=your_email@gmail.com
EMAIL_RECEIVER=receiver_email@gmail.com
EMAIL_PASSWORD=your_16_character_app_password
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587
```

Keep `.env` private and do not commit it to GitHub.

## 9. Audit Logging

Every detected file event is recorded in:

```text
logs/audit.log
```

Example:

```text
2026-12-05 18:20:10 | FILE_CREATED | new_file.txt | C:/FIM-Test/new_file.txt

2026-12-05 18:21:15 | FILE_MODIFIED | config.txt | C:/FIM-Test/config.txt

2026-12-05 18:22:30 | FILE_DELETED | old_file.txt | C:/FIM-Test/old_file.txt
```

The audit log helps maintain a history of file changes.

Clearing the Recent Events table does not delete the persistent audit log. The application also provides a separate option to clear the audit log file with confirmation.

## 10. How SHA-256 Integrity Verification Works

SHA-256 is a cryptographic hash algorithm that generates a fixed-length 256-bit digest from input data.

This project uses SHA-256 to calculate a hash for each monitored file.

The process:

1. Read the file contents in chunks.
2. Calculate the SHA-256 hash.
3. Store the hash in the initial baseline.
4. Calculate the hash again during subsequent scans.
5. Compare the new hash with the previous hash.
6. If the hashes differ, report a `FILE_MODIFIED` event.

This allows the application to detect content changes even when the file size or modification timestamp remains unchanged.

## 11. Automated Testing

The project includes unit tests using Python's built-in `unittest` framework.

Run the tests using:

```bash
python -m unittest discover -s tests -v
```

### Test Cases

| Test Case | Purpose |
|---|---|
| SHA-256 Hash Verification | Checks whether file content changes produce different hashes. |
| Recursive Folder Scanning | Verifies that files in nested directories are included. |
| File Change Detection | Tests file creation, modification, and deletion detection. |
| Duplicate File Names | Verifies that files with identical names in different folders are tracked separately. |

Expected result:

```text
Ran 4 tests

OK
```

## 12. Security Considerations and Limitations

- The application uses periodic scanning rather than real-time filesystem event monitoring.
- The default scan interval is 5 seconds.
- SHA-256 is used to detect file content changes relative to the current baseline.
- Symbolic links are excluded from scanning.
- The baseline is stored in application memory and is not protected against tampering.
- The application does not identify the user or process responsible for a file change.
- It does not detect malware, ransomware, or malicious processes.
- Email notifications depend on network availability and valid SMTP credentials.
- This is an educational cybersecurity project, not a replacement for enterprise FIM solutions.

## 13. Future Enhancements

Possible improvements include:

- Real-time file monitoring using Watchdog.
- Persistent baseline storage.
- Baseline authentication and tamper protection.
- User authentication and access control.
- Database integration for audit events.
- SIEM integration for centralized security monitoring.
- File ownership and process-level change tracking.
- Advanced reporting and visualization.

## 14. Learning Outcomes

Through this project, the following concepts were explored:

- File Integrity Monitoring principles.
- Cryptographic hashing using SHA-256.
- Recursive file and directory scanning.
- Change detection and baseline comparison.
- Python threading and GUI development.
- Audit logging and event tracking.
- SMTP email notification integration.
- Unit testing and cybersecurity fundamentals.

## 15. Conclusion

The File Integrity Monitoring System demonstrates how cryptographic hashing and periodic file scanning can be used to identify unexpected changes in files and directories.

By combining SHA-256 verification, recursive scanning, audit logging, and email notifications, the project provides a beginner-friendly implementation of an important cybersecurity monitoring technique.
