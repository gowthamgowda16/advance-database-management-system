"""
Database Initialization and Migration Runner
Checks the database connection, executes migration scripts if needed,
and provisions demo user credentials for existing customer records.
"""

import os
from dotenv import load_dotenv
import mysql.connector
from werkzeug.security import generate_password_hash

load_dotenv()

# Support both MYSQL_* and DB_* environment variables
DB_HOST = os.getenv('MYSQL_HOST', os.getenv('DB_HOST', '127.0.0.1'))
DB_PORT = int(os.getenv('MYSQL_PORT', os.getenv('DB_PORT', 3306)))
DB_NAME = os.getenv('MYSQL_DATABASE', os.getenv('DB_NAME', 'BANK_DB'))
DB_USER = os.getenv('MYSQL_USER', os.getenv('DB_USER', 'root'))
DB_PASSWORD = os.getenv('MYSQL_PASSWORD', os.getenv('DB_PASSWORD', ''))


def get_db_connection():
    return mysql.connector.connect(
        host=DB_HOST,
        port=DB_PORT,
        user=DB_USER,
        password=DB_PASSWORD,
        database=DB_NAME
    )


def run_migration():
    migration_file = os.path.join(os.path.dirname(__file__), 'database', 'migrations', '001_auth_and_audit.sql')
    if not os.path.exists(migration_file):
        print(f"[-] Migration file not found: {migration_file}")
        return

    print(f"[+] Applying migration: {migration_file}")
    conn = get_db_connection()
    cursor = conn.cursor()

    with open(migration_file, 'r', encoding='utf-8') as f:
        sql = f.read()

    # Split statements
    statements = [stmt.strip() for stmt in sql.split(';') if stmt.strip() and not stmt.strip().startswith('--')]
    for stmt in statements:
        if stmt:
            cursor.execute(stmt)
    conn.commit()
    cursor.close()
    conn.close()
    print("[+] Migration applied successfully.")


def seed_demo_users():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    # 1. Ensure Admin Account
    admin_pw_hash = generate_password_hash('AdminPassword123!')
    cursor.execute("SELECT auth_id FROM USER_AUTH WHERE username = 'admin'")
    admin_row = cursor.fetchone()
    if not admin_row:
        cursor.execute("""
            INSERT INTO USER_AUTH (username, email, password_hash, role, is_active)
            VALUES ('admin', 'admin@bank.com', %s, 'admin', 1)
        """, (admin_pw_hash,))
        print("[+] Created admin account: 'admin' (Password: AdminPassword123!)")
    else:
        cursor.execute("""
            UPDATE USER_AUTH 
            SET password_hash = %s, role = 'admin', is_active = 1 
            WHERE auth_id = %s
        """, (admin_pw_hash, admin_row['auth_id']))
        print("[+] Verified and updated admin password: 'admin' (Password: AdminPassword123!)")

    # 2. Ensure Customer Demo Users
    cursor.execute("SELECT customer_id, customer_name, email FROM customer WHERE customer_id IN (1, 2, 3)")
    customers = cursor.fetchall()

    demo_creds = {
        1: ('arun', 'arun@example.com', 'UserPassword123!'),
        2: ('rahul', 'rahul@example.com', 'UserPassword123!'),
        3: ('priya', 'priya@example.com', 'UserPassword123!')
    }

    for cust in customers:
        cid = cust['customer_id']
        if cid in demo_creds:
            username, email, password = demo_creds[cid]
            pw_hash = generate_password_hash(password)
            cursor.execute("SELECT auth_id FROM USER_AUTH WHERE username = %s OR customer_id = %s", (username, cid))
            row = cursor.fetchone()
            if not row:
                cursor.execute("""
                    INSERT INTO USER_AUTH (customer_id, username, email, password_hash, role, is_active)
                    VALUES (%s, %s, %s, %s, 'user', 1)
                """, (cid, username, cust['email'] or email, pw_hash))
                print(f"[+] Seeded demo user account: '{username}' linked to Customer ID {cid}")
            else:
                cursor.execute("""
                    UPDATE USER_AUTH 
                    SET password_hash = %s, role = 'user', is_active = 1 
                    WHERE auth_id = %s
                """, (pw_hash, row['auth_id']))
                print(f"[+] Updated demo user credentials: '{username}' (Password: UserPassword123!)")

    conn.commit()
    cursor.close()
    conn.close()
    print("[+] Demo user setup complete.")


if __name__ == '__main__':
    print("Initializing Bank Management System Database...")
    run_migration()
    seed_demo_users()
    print("Database is ready.")

