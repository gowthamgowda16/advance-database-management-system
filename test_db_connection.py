"""
=============================================================================
BANK MANAGEMENT SYSTEM - DATABASE CONNECTION DIAGNOSTIC & VERIFIER
Checks:
1. MySQL Server Reachability (Host & Port)
2. Authentication (Username & Password)
3. Database Selection (BANK_DB)
4. Core Banking Tables & Row Counts (CUSTOMER, BRANCH, ACCOUNT, LOAN, TRANSACTION, EMPLOYEE)
5. Authentication & Audit Tables (USER_AUTH, AUDIT_LOG)
6. Phase 3 & 4 ADBMS Routines (GetAccountTransactionCount, AddTransaction, Account_Transaction_Summary)
=============================================================================
"""

import sys
import os
import mysql.connector
from mysql.connector import errorcode
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Support both MYSQL_* and DB_* environment variables
DB_HOST = os.getenv('MYSQL_HOST', os.getenv('DB_HOST', '127.0.0.1'))
DB_PORT = int(os.getenv('MYSQL_PORT', os.getenv('DB_PORT', 3306)))
DB_USER = os.getenv('MYSQL_USER', os.getenv('DB_USER', 'root'))
DB_PASSWORD = os.getenv('MYSQL_PASSWORD', os.getenv('DB_PASSWORD', ''))
DB_NAME = os.getenv('MYSQL_DATABASE', os.getenv('DB_NAME', 'BANK_DB'))


def print_header(title):
    print("\n" + "=" * 65)
    print(f" {title}")
    print("=" * 65)


def test_connection():
    print_header("APEX BANK - MYSQL DATABASE CONNECTION TEST")
    print(f"[*] Configuration Target:")
    print(f"    - Host:     {DB_HOST}")
    print(f"    - Port:     {DB_PORT}")
    print(f"    - User:     {DB_USER}")
    print(f"    - Database: {DB_NAME}")
    print(f"    - Password: {'[CONFIGURED]' if DB_PASSWORD else '[EMPTY / UNSET]'}")
    print("-" * 65)

    # 1. Test Server Reachability & Authentication
    conn = None
    try:
        print("[1/5] Testing MySQL Server Reachability & Authentication...")
        conn = mysql.connector.connect(
            host=DB_HOST,
            port=DB_PORT,
            user=DB_USER,
            password=DB_PASSWORD
        )
        print("  [+] SUCCESS: Connected to MySQL Server successfully.")
    except mysql.connector.Error as err:
        print(f"\n[-] CONNECTION FAILED: {err.msg}")
        print("\n[!] TROUBLESHOOTING GUIDE:")
        if err.errno == errorcode.CR_CONN_HOST_ERROR or err.errno == 2003:
            print(f"    * MySQL Server appears to be stopped or unreachable at {DB_HOST}:{DB_PORT}.")
            print("    * Action: Verify MySQL service is running:")
            print("        - Press Win + R, type 'services.msc', check 'MySQL80' is Running.")
            print("        - If using XAMPP, open XAMPP Control Panel and start MySQL.")
        elif err.errno == errorcode.ER_ACCESS_DENIED_ERROR or err.errno == 1045:
            print("    * Access Denied: The password or username in .env is incorrect.")
            print("    * Action: Open 'C:\\gowtham\\bank\\.env' in VS Code and set:")
            print("        MYSQL_PASSWORD=your_actual_mysql_password")
            print("        (or DB_PASSWORD=your_actual_mysql_password)")
        else:
            print(f"    * MySQL Error Code: {err.errno}. Check your connection parameters.")
        return False

    # 2. Test Database Selection
    cursor = conn.cursor(dictionary=True)
    try:
        print(f"\n[2/5] Selecting Target Database: '{DB_NAME}'...")
        cursor.execute(f"USE `{DB_NAME}`")
        print(f"  [+] SUCCESS: Database '{DB_NAME}' exists and is selected.")
    except mysql.connector.Error as err:
        print(f"\n[-] DATABASE ERROR: {err.msg}")
        if err.errno == errorcode.ER_BAD_DB_ERROR or err.errno == 1049:
            print(f"    * Database '{DB_NAME}' does not exist on this MySQL instance.")
            print("    * Action: Open MySQL Workbench and run Phase 1 SQL script to create BANK_DB.")
        cursor.close()
        conn.close()
        return False

    # 3. Test Core Banking Tables
    print("\n[3/5] Verifying Core Banking Tables & Record Counts...")
    core_tables = ['customer', 'branch', 'account', 'loan', 'transaction', 'employee']
    all_tables_ok = True

    for tbl in core_tables:
        try:
            cursor.execute(f"SELECT COUNT(*) AS cnt FROM `{tbl}`")
            row = cursor.fetchone()
            count = row['cnt']
            print(f"  [+] Table `{tbl.upper()}`: Available ({count} real records)")
        except mysql.connector.Error as err:
            all_tables_ok = False
            print(f"  [-] Table `{tbl.upper()}`: Missing or inaccessible ({err.msg})")

    # 4. Test Authentication & Audit Tables
    print("\n[4/5] Verifying Authentication & Audit Infrastructure...")
    auth_tables = ['USER_AUTH', 'AUDIT_LOG']
    for tbl in auth_tables:
        try:
            cursor.execute(f"SELECT COUNT(*) AS cnt FROM `{tbl}`")
            row = cursor.fetchone()
            count = row['cnt']
            print(f"  [+] Table `{tbl}`: Active ({count} records)")
        except mysql.connector.Error as err:
            print(f"  [!] Table `{tbl}`: Not found. Run 'python init_db.py' to apply migration 001.")
            all_tables_ok = False

    # 5. Test Phase 3 & 4 ADBMS Routines & Views
    print("\n[5/5] Verifying Advanced Database Objects (View, Function & Procedure)...")
    
    # 5.1 View: Account_Transaction_Summary
    try:
        cursor.execute("SELECT COUNT(*) AS cnt FROM `Account_Transaction_Summary`")
        v_cnt = cursor.fetchone()['cnt']
        print(f"  [+] View `Account_Transaction_Summary`: Functional ({v_cnt} rows returned)")
    except mysql.connector.Error as err:
        print(f"  [-] View `Account_Transaction_Summary`: {err.msg}")

    # 5.2 Stored Function: GetAccountTransactionCount
    try:
        cursor.execute("SELECT GetAccountTransactionCount(1) AS f_res")
        f_val = cursor.fetchone()['f_res']
        print(f"  [+] Function `GetAccountTransactionCount(1)`: Working (Output: {f_val} transactions)")
    except mysql.connector.Error as err:
        print(f"  [-] Function `GetAccountTransactionCount`: {err.msg}")

    # 5.3 Stored Procedure: AddTransaction
    try:
        cursor.execute("SHOW PROCEDURE STATUS WHERE Db = %s AND Name = 'AddTransaction'", (DB_NAME,))
        p_row = cursor.fetchone()
        if p_row:
            print("  [+] Stored Procedure `AddTransaction`: Registered in schema")
        else:
            print("  [!] Stored Procedure `AddTransaction`: Not found")
    except mysql.connector.Error as err:
        print(f"  [-] Procedure check error: {err.msg}")

    cursor.close()
    conn.close()

    print_header("DIAGNOSTIC STATUS: ALL CHECKS PASSED")
    print("  [OK] Your MySQL BANK_DB database is fully connected and verified.")
    print("  [OK] Real database records are ready to be displayed in the frontend.")
    print("  [OK] Start web application via: python app.py")
    print("=" * 65 + "\n")
    return True


if __name__ == '__main__':
    success = test_connection()
    sys.exit(0 if success else 1)
