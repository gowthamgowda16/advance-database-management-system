"""
Bank Management System - Administrator Creation Script
Creates an administrator account with the 'admin' role in the USER_AUTH table.
Admin accounts have customer_id = NULL to ensure no accidental linkage to customer banking records.
"""

import sys
import os
import re
import getpass
import argparse
from dotenv import load_dotenv
import mysql.connector
from werkzeug.security import generate_password_hash

# Load environment variables
load_dotenv()

# Support both MYSQL_* and DB_* environment variables
DB_HOST = os.getenv('MYSQL_HOST', os.getenv('DB_HOST', '127.0.0.1'))
DB_PORT = int(os.getenv('MYSQL_PORT', os.getenv('DB_PORT', 3306)))
DB_NAME = os.getenv('MYSQL_DATABASE', os.getenv('DB_NAME', 'BANK_DB'))
DB_USER = os.getenv('MYSQL_USER', os.getenv('DB_USER', 'root'))
DB_PASSWORD = os.getenv('MYSQL_PASSWORD', os.getenv('DB_PASSWORD', ''))

EMAIL_REGEX = r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$'


def get_db_connection():
    return mysql.connector.connect(
        host=DB_HOST,
        port=DB_PORT,
        user=DB_USER,
        password=DB_PASSWORD,
        database=DB_NAME
    )


def validate_email(email):
    return re.match(EMAIL_REGEX, email) is not None


def create_admin(username, email, password):
    username = username.strip()
    email = email.strip().lower()

    if len(username) < 3:
        print("[-] Error: Username must be at least 3 characters long.")
        return False

    if not validate_email(email):
        print("[-] Error: Invalid email format.")
        return False

    if len(password) < 6:
        print("[-] Error: Password must be at least 6 characters long.")
        return False

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        # Check for existing username or email
        cursor.execute(
            "SELECT auth_id, username, email FROM USER_AUTH WHERE username = %s OR email = %s",
            (username, email)
        )
        existing = cursor.fetchone()
        password_hash = generate_password_hash(password)

        if existing:
            # Update password for the existing admin account
            cursor.execute("""
                UPDATE USER_AUTH
                SET password_hash = %s, role = 'admin', is_active = 1
                WHERE auth_id = %s
            """, (password_hash, existing['auth_id']))
            conn.commit()
            print(f"[+] Success: Password for Admin '{existing['username']}' ({existing['email']}) has been updated successfully!")
            return True

        # Insert Admin (customer_id is NULL for admin accounts)
        insert_sql = """
            INSERT INTO USER_AUTH (customer_id, username, email, password_hash, role, is_active)
            VALUES (NULL, %s, %s, %s, 'admin', 1)
        """
        cursor.execute(insert_sql, (username, email, password_hash))
        admin_id = cursor.lastrowid

        # Insert audit log record
        audit_sql = """
            INSERT INTO AUDIT_LOG (user_id, username, action_type, affected_table, affected_id, description, status)
            VALUES (%s, %s, 'ADMIN_CREATION', 'USER_AUTH', %s, 'Admin account initialized via CLI', 'SUCCESS')
        """
        cursor.execute(audit_sql, (admin_id, username, str(admin_id)))

        conn.commit()
        print(f"[+] Success: Administrator account '{username}' (Email: {email}) created successfully (ID: {admin_id}).")
        print("[+] Role assigned: 'admin'. customer_id is NULL (isolated from customer banking data).")
        return True

    except mysql.connector.Error as err:
        if conn:
            conn.rollback()
        print(f"[-] Database Error: {err}")
        return False
    finally:
        if conn:
            conn.close()


def main():
    parser = argparse.ArgumentParser(description="Create the primary or additional Administrator account.")
    parser.add_argument("--username", help="Admin username")
    parser.add_argument("--email", help="Admin email address")
    parser.add_argument("--password", help="Admin password (optional; if omitted, prompt will be hidden)")

    args = parser.parse_args()

    print("=" * 60)
    print(" BANK MANAGEMENT SYSTEM - ADMINISTRATOR ACCOUNT SETUP")
    print("=" * 60)

    username = args.username
    if not username:
        username = input("Enter Admin Username: ").strip()

    email = args.email
    if not email:
        email = input("Enter Admin Email: ").strip()

    password = args.password
    if not password:
        password = getpass.getpass("Enter Admin Password: ").strip()
        confirm_password = getpass.getpass("Confirm Admin Password: ").strip()
        if password != confirm_password:
            print("[-] Error: Passwords do not match.")
            sys.exit(1)

    success = create_admin(username, email, password)
    if not success:
        sys.exit(1)


if __name__ == '__main__':
    main()

