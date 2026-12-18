# 🏛️ APEX BANK — BANK MANAGEMENT SYSTEM (BMS)
### Python, Flask, MySQL & Role-Based Access Control (Admin & User)
**College Course Project:** Advanced Database Management Systems (ADBMS) / Data Structures & DBMS

---

## 1. Project Overview

**Apex Bank Management System** is a full-featured, secure, and modern web application developed in Python (Flask) and MySQL 8.0. It preserves and enhances the four-phase database architecture (Phase 1: Table Modelling, Phase 2: Constraints & Checks, Phase 3: Analytical Queries, Views & Stored Procedures/Functions, Phase 4: ACID Concurrency & Transactions) by integrating an enterprise-grade authentication system, role-based access control (RBAC), executive admin management portal, isolated customer banking dashboard, and a system audit trail.

```
┌────────────────────────────────────────────────────────┐
│         Frontend Client (HTML5 / CSS3 / Vanilla JS)    │
│  - Modern Banking Theme (Navy / White / Emerald / Teal)│
│  - Responsive Navigation Drawer & Clean Modal Forms   │
│  - Interactive Visual Analytics with Chart.js          │
└───────────────────────────┬────────────────────────────┘
                            │ HTTP POST/GET (Session Cookies + CSRF Protection)
                            ▼
┌────────────────────────────────────────────────────────┐
│            Flask Web Application (Python 3.14)         │
│  - Role-Based Authentication & Cryptographic Hashing  │
│  - RBAC Decorators: @login_required, @admin_required   │
│  - URL Tampering Prevention & Strict Data Isolation   │
│  - Audit Trail Engine (AUDIT_LOG table recorder)       │
└───────────────────────────┬────────────────────────────┘
                            │ mysql-connector-python (ACID Transactions)
                            ▼
┌────────────────────────────────────────────────────────┐
│            MySQL Server 8.0 Database (BANK_DB)         │
│  - 3NF Normalized Entities: CUSTOMER, BRANCH, ACCOUNT  │
│    LOAN, TRANSACTION, EMPLOYEE, USER_AUTH, AUDIT_LOG   │
│  - Concurrency Locking: SELECT ... FOR UPDATE          │
│  - Stored Procedure: AddTransaction                    │
│  - Stored Function: GetAccountTransactionCount         │
│  - Analytical View: Account_Transaction_Summary        │
└────────────────────────────────────────────────────────┘
```

---

## 2. Key Features

### 🔐 Authentication & Role-Based Security
- **Dual-Role Sign In:** Distinct choice between **Admin Login** and **User Login** on the login page.
- **Server-Side Role Verification:** Cryptographic check ensures an account's database role matches the selected portal. Users cannot log into the Admin portal, and Admins are directed to the appropriate portal.
- **Password Security:** Passwords hashed with Werkzeug’s secure hashing algorithm (`scrypt`/`pbkdf2`). Plaintext passwords are never stored or logged.
- **Session Security:** `HTTPOnly`, `SameSite=Lax` cookies, automatic session regeneration upon sign in, and complete session cleanup upon logout.
- **CSRF Token Protection:** Every state-changing form includes a cryptographically unique token verified on the server.
- **Customer Isolation & Tampering Protection:** Normal users can strictly view only records matching their authenticated `customer_id`. Direct URL manipulation (e.g. attempting to view `/user/transactions?account_id=999`) is rejected with access denial.

### 👑 Administrator Portal (`/admin/dashboard`)
1. **Executive Dashboard:** Live summary cards (Customers, Active Accounts, Total Balances, Total Loans, Branches, Employees) and Chart.js graphs for account distribution and transaction volume.
2. **Customer Management (`/admin/customers`):** Search, register new customers, edit customer profiles, and inspect linked accounts, loans, and complete transaction history.
3. **Account Management (`/admin/accounts`):** Open savings/current accounts with opening deposits, update account statuses (`ACTIVE`, `INACTIVE`, `CLOSED`), and inspect live balances.
4. **Transaction Ledger (`/admin/transactions`):** View all historical deposits and withdrawals with real-time filtering, search, and counter transaction processing with explicit confirmation.
5. **Loan Portfolio (`/admin/loans`):** Register loan files, review principal and interest rates, and update statuses (`PENDING`, `APPROVED`, `REJECTED`, `CLOSED`).
6. **Branch Network (`/admin/branches`):** Add and edit branches across cities with automatic tracking of accounts and employee counts.
7. **Employee Management (`/admin/employees`):** Assign staff to branches with designation, salary constraints (`CHECK salary >= 0`), and contact details.
8. **Reports & Analytics (`/admin/reports`):** Comprehensive ADBMS reporting using SQL aggregations, the live `Account_Transaction_Summary` view, and the `GetAccountTransactionCount` stored function.
9. **User Accounts & Roles (`/admin/user-accounts`):** Activate or deactivate customer portal logins.
10. **System Audit Logs (`/admin/audit-logs`):** Immutable trail of administrative and financial actions with timestamp, user ID, affected table, and status.
11. **Password Change (`/admin/change-password`):** Secure self-service password update.

### 👤 Customer Portal (`/user/dashboard`)
1. **My Dashboard:** Personalized welcome banner, current net balance across accounts, and recent ledger activity.
2. **My Profile (`/user/profile`):** View personal identity details and update contact information (phone number and address).
3. **My Accounts (`/user/accounts`):** View linked accounts, balances, account types, and assigned branches.
4. **My Transactions (`/user/transactions`):** Dedicated transaction ledger filtered strictly to the customer's own accounts with type and account search.
5. **My Loans (`/user/loans`):** View sanctioned loans, interest rates, principal amounts, and maturity dates.
6. **Password Change (`/user/change-password`):** Customer password update.

---

## 3. Technology Stack

- **Backend:** Python 3.14, Flask 3.1.2
- **Database:** MySQL 8.0 (InnoDB Engine)
- **Database Driver:** `mysql-connector-python 26.10.0`
- **Password Security:** Werkzeug Security (`generate_password_hash`, `check_password_hash`)
- **Environment Management:** `python-dotenv`
- **Frontend:** HTML5, CSS3, Vanilla JavaScript (Fetch & DOM manipulation), Jinja2 Layout Inheritance
- **Visual Analytics:** Chart.js 4.x
- **Development Environment:** Visual Studio Code (Windows 10/11)

---

## 4. Database Schema & Architecture

The database is normalized to **3NF** in MySQL under database name `BANK_DB`:

| Table Name | Description | Key Constraints |
| :--- | :--- | :--- |
| `CUSTOMER` | Customer personal demographics | Primary Key (`customer_id`), Unique (`email`) |
| `BRANCH` | Bank branches across locations | Primary Key (`branch_id`), Unique (`branch_name`) |
| `ACCOUNT` | Bank accounts linked to customer & branch | Foreign Keys (`customer_id`, `branch_id`), `CHECK (balance >= 0)`, `CHECK (status IN ('ACTIVE','INACTIVE','CLOSED'))` |
| `LOAN` | Loan agreements | Foreign Key (`customer_id`), `CHECK (loan_amount > 0)`, `CHECK (interest_rate >= 0)` |
| `TRANSACTION` | Ledger of financial deposits and withdrawals | Foreign Key (`account_id`), `CHECK (amount > 0)` |
| `EMPLOYEE` | Branch staff and management | Foreign Key (`branch_id`), `CHECK (salary >= 0)` |
| `USER_AUTH` | Portal authentication & authorization credentials | Foreign Key (`customer_id`), Unique (`username`, `email`), `CHECK (role IN ('admin','user'))` |
| `AUDIT_LOG` | Immutable administrative audit events | Primary Key (`log_id`), Indexed on (`created_at`, `action_type`) |

### Phase 3 & 4 Advanced ADBMS Database Objects
- **Stored Procedure `AddTransaction`:** Implements atomic row locking (`SELECT ... FOR UPDATE`), verifies active account status and withdrawal balance, updates balance, and logs transaction atomically.
- **Stored Function `GetAccountTransactionCount(p_account_id)`:** Returns the total count of transactions for an account.
- **Analytical View `Account_Transaction_Summary`:** Multi-table join view aggregating customer name, account number, transaction date, type, and amount.

---

## 5. Installation & Setup Instructions (Windows / VS Code)

### Prerequisites
1. **Python 3.10+** (Tested on Python 3.14 64-bit)
2. **MySQL Server 8.0** installed and running on port 3306 (or XAMPP MySQL)
3. **Visual Studio Code**

### Step 1: Clone or Open the Project
Open VS Code in the project folder:
```powershell
cd C:\gowtham\bank
code .
```

### Step 2: Install Python Dependencies
Open the VS Code integrated terminal (`Ctrl + ~`) and run:
```powershell
python -m pip install -r requirements.txt
```

### Step 3: Configure Environment Variables
Open your local `.env` file (or copy `.env.example`):
```powershell
Copy-Item .env.example .env
```
Open `.env` in VS Code and set your MySQL password:
```env
# =======================================================
# MySQL Database Connection Settings
# =======================================================
MYSQL_HOST=127.0.0.1
MYSQL_PORT=3306
MYSQL_USER=root
MYSQL_PASSWORD=YOUR_ACTUAL_LOCAL_MYSQL_PASSWORD
MYSQL_DATABASE=BANK_DB

# =======================================================
# Flask Security & Session Settings
# =======================================================
SECRET_KEY=bms_super_secret_key_college_project_2026_secure
FLASK_ENV=development
FLASK_DEBUG=True
PORT=5000
```

### Step 4: Test Database Connectivity
Run the diagnostic test script to verify reachability, authentication, and table access before launching the server:
```powershell
python test_db_connection.py
```
This runs 5 automated checks:
1. Ping MySQL Server on `127.0.0.1:3306`
2. Authenticate with `root` & `MYSQL_PASSWORD`
3. Select `BANK_DB`
4. Verify core tables (`CUSTOMER`, `BRANCH`, `ACCOUNT`, `LOAN`, `TRANSACTION`, `EMPLOYEE`)
5. Verify ADBMS objects (Stored function `GetAccountTransactionCount`, procedure `AddTransaction`, and view `Account_Transaction_Summary`)

### Step 5: Apply Database Migrations & Seed Demo Accounts (One-Time)
Run the migration script to provision the `USER_AUTH` and `AUDIT_LOG` tables without modifying existing records:
```powershell
python init_db.py
```
*Note: This script is safe and idempotent. It never drops tables or overwrites existing customer data.*

### Step 6: Create or Verify Administrator Account
```powershell
python create_admin.py --username admin --email admin@bank.com --password AdminPassword123!
```

### Step 7: Launch the Web Application (Dual Execution Modes)

The system supports two execution workflows:

#### 🔹 Option A: Direct Terminal Execution (Flask Built-in Server)
1. **Using Terminal:**
   ```powershell
   cd C:\gowtham\bank
   python app.py
   ```
2. **Using One-Click Script:** Double-click `run_terminal.bat`.
3. Open your browser and navigate to:
   ```
   http://127.0.0.1:5000
   ```

---

#### 🔹 Option B: Apache Tomcat 10 Execution (`bank.war` Webapp)
1. **Tomcat Installation Path:** `C:\Tomcat\apache-tomcat-10.1.59\bin`
2. **Launch Tomcat:**
   - **Method 1 (Command Line):**
     ```powershell
     cd C:\Tomcat\apache-tomcat-10.1.59\bin
     .\startup.bat
     ```
   - **Method 2 (One-Click Script):** Double-click `run_tomcat.bat` in `C:\gowtham\bank`.
3. Open your browser and navigate to:
   ```
   http://localhost:8080/bank/
   ```
4. **How Tomcat Integration Works:**
   - Tomcat 10 hosts `bank.war` (`/bank` context) using `BankTomcatProxyServlet` (`jakarta.servlet.http.HttpServlet`).
   - The servlet acts as a reverse proxy gateway forwarding requests to the Python Flask backend at `http://127.0.0.1:5000` while setting `X-Forwarded-Prefix: /bank`, `X-Forwarded-Host`, and session/cookie path rewriting.
   - If the Flask backend process is not yet running, `BankTomcatProxyServlet` automatically launches `python app.py` from `C:\gowtham\bank` in the background.
5. **Rebuilding / Redeploying to Tomcat:**
   If you modify servlet or configuration files, run:
   ```powershell
   .\deploy_to_tomcat.bat
   ```

---

## 6. Pre-Configured Demo Credentials

For classroom presentation and grading, convenient quick-fill buttons are provided on the login page:

| Role | Username | Password | Purpose |
| :--- | :--- | :--- | :--- |
| **👑 Admin** | `admin` | `AdminPassword123!` | Full Bank Management & Audit Authority |
| **👤 User (Customer #1)** | `arun` | `UserPassword123!` | Arun Kumar (Savings Account #1) |
| **👤 User (Customer #2)** | `rahul` | `UserPassword123!` | Rahul Sharma (Current Account #2) |
| **👤 User (Customer #3)** | `priya` | `UserPassword123!` | Priya Rao (Savings Account #3) |

---

## 7. Verification & Automated Test Suite

A complete unit and integration test suite is included in `tests/test_bms.py`. To execute all 13 comprehensive tests:
```powershell
python -m unittest tests/test_bms.py
```

Expected output:
```
.............
----------------------------------------------------------------------
Ran 13 tests in 1.749s

OK
```

### Verified Test Scenarios:
1. **Login Page:** Loads with role selector, form inputs, show/hide password buttons.
2. **Registration:** Public registration creates accounts with `user` role and stores password hash.
3. **Duplicate Prevention:** Existing usernames and emails are rejected.
4. **Role Enforcement:** Authenticated role must match the selected portal role; cross-role logins are blocked.
5. **Private Route Protection:** Unauthenticated requests redirect to login.
6. **Admin Isolation:** Normal users cannot open admin customer/account/transaction pages.
7. **Customer URL Isolation:** Users cannot query transactions of accounts belonging to other customers.
8. **ACID Ledger Operations:** Deposits increase balance; withdrawals decrease balance; overdrafts are rejected; rollback keeps balances unchanged.
9. **Branch & Employee Management:** Admin can add and assign employees to branches.
10. **Audit Trail:** Sensitive operations produce immutable records in `AUDIT_LOG`.
11. **ADBMS Database Features:** Stored function `GetAccountTransactionCount` and View `Account_Transaction_Summary` execute dynamically.

---

## 8. Academic Demo Disclaimer

This Bank Management System was developed as an academic demonstration project for college coursework in Advanced Database Management Systems (ADBMS) and Data Structures & DBMS. Financial operations demonstrate atomic transactions, row-level concurrency locking (`SELECT ... FOR UPDATE`), referential integrity, and database normalization. Real-world commercial banking systems require external multi-factor authentication (MFA/SMS OTP), hardware security modules (HSM), PCI-DSS compliance, and core banking settlement networks.

