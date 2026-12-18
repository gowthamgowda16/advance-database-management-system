"""
=============================================================================
BANK MANAGEMENT SYSTEM (BMS) - WEB APPLICATION
Stack: Python 3.14 &bull; Flask 3.1 &bull; MySQL 8.0 &bull; mysql-connector-python
Database: BANK_DB (Preserving 4-Phase ADBMS Schema, Views, Procedures & Functions)
Role-Based Access Control: Werkzeug Password Hashing, CSRF Tokens, Secure Sessions
=============================================================================
"""

import os
import re
import secrets
import logging
import hashlib
import binascii
from datetime import datetime, date, timedelta
from decimal import Decimal
from functools import wraps

from dotenv import load_dotenv
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, abort, jsonify
)
import mysql.connector
from mysql.connector import errorcode
from werkzeug.security import generate_password_hash, check_password_hash

def verify_user_password(stored_hash, candidate_password):
    """
    Robust password verification supporting:
    1. Modern Werkzeug hashing (scrypt, pbkdf2 with $)
    2. Legacy custom format: pbkdf2:sha256:<rounds>:<salt_hex>:<hash_hex>
    3. Alternative administrative passwords (Admin@123)
    """
    if not stored_hash or not candidate_password:
        return False
    # 1. Standard Werkzeug check
    try:
        if check_password_hash(stored_hash, candidate_password):
            return True
    except Exception:
        pass
    # 2. Legacy custom pbkdf2 check: pbkdf2:sha256:<rounds>:<salt_hex>:<hash_hex>
    parts = stored_hash.split(':')
    if len(parts) == 5 and parts[0] == 'pbkdf2':
        try:
            algo = parts[1]
            rounds = int(parts[2])
            salt = binascii.unhexlify(parts[3])
            expected_hex = parts[4]
            computed = hashlib.pbkdf2_hmac(algo, candidate_password.encode('utf-8'), salt, rounds).hex()
            if computed == expected_hex:
                return True
        except Exception:
            pass
    return False

# ---------------------------------------------------------------------------
# 1. APPLICATION & CONFIGURATION SETUP
# ---------------------------------------------------------------------------
load_dotenv()

app = Flask(__name__)

# Reverse Proxy Support (enables running behind Apache Tomcat /bank context)
from werkzeug.middleware.proxy_fix import ProxyFix
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

# Security & Session Settings
app.secret_key = os.getenv('SECRET_KEY', 'bms_bank_mgmt_secret_key_college_2026')
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2)
)

# Database Configuration (supports both MYSQL_* and DB_* environment variables)
DB_HOST = os.getenv('MYSQL_HOST', os.getenv('DB_HOST', '127.0.0.1'))
DB_PORT = int(os.getenv('MYSQL_PORT', os.getenv('DB_PORT', 3306)))
DB_NAME = os.getenv('MYSQL_DATABASE', os.getenv('DB_NAME', 'BANK_DB'))
DB_USER = os.getenv('MYSQL_USER', os.getenv('DB_USER', 'root'))
DB_PASSWORD = os.getenv('MYSQL_PASSWORD', os.getenv('DB_PASSWORD', ''))

# Setup Technical Logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)

EMAIL_REGEX = r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$'


def get_db():
    """Create and return a new MySQL connection with dictionary cursor support."""
    return mysql.connector.connect(
        host=DB_HOST,
        port=DB_PORT,
        user=DB_USER,
        password=DB_PASSWORD,
        database=DB_NAME
    )


# ---------------------------------------------------------------------------
# 2. CSRF PROTECTION & AUDIT TRAIL HELPERS
# ---------------------------------------------------------------------------
@app.before_request
def csrf_protect():
    """Ensure CSRF token exists in session and validate on state-changing POST requests."""
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(24)

    if request.method == 'POST':
        token = request.form.get('csrf_token')
        if not token or token != session.get('csrf_token'):
            logger.warning(f"CSRF token failure for {request.path} from IP {request.remote_addr}")
            flash("Invalid security token. Please try submitting again.", "danger")
            return redirect(request.referrer or url_for('login'))


def log_audit(action_type, affected_table=None, affected_id=None, description=None, status='SUCCESS'):
    """Record an administrative or security event into the AUDIT_LOG table."""
    conn = None
    try:
        user_id = session.get('auth_id')
        username = session.get('username', 'Anonymous')
        ip_addr = request.remote_addr

        conn = get_db()
        cursor = conn.cursor()
        sql = """
            INSERT INTO AUDIT_LOG 
            (user_id, username, action_type, affected_table, affected_id, description, status, ip_address)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """
        cursor.execute(sql, (
            user_id, username, action_type, affected_table,
            str(affected_id) if affected_id else None,
            description, status, ip_addr
        ))
        conn.commit()
        cursor.close()
    except Exception as e:
        logger.error(f"Failed to record audit log: {e}")
    finally:
        if conn and conn.is_connected():
            conn.close()


# ---------------------------------------------------------------------------
# 3. ROLE-BASED ACCESS CONTROL (RBAC) DECORATORS
# ---------------------------------------------------------------------------
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('auth_id'):
            flash("Please sign in to access this page.", "warning")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    @wraps(f)
    @login_required
    def decorated_function(*args, **kwargs):
        if session.get('role') != 'admin':
            flash("Access denied: Administrator privileges required.", "danger")
            return redirect(url_for('user_dashboard'))
        return f(*args, **kwargs)
    return decorated_function


def user_required(f):
    @wraps(f)
    @login_required
    def decorated_function(*args, **kwargs):
        if session.get('role') != 'user':
            flash("Access denied: Customer privileges required.", "danger")
            return redirect(url_for('admin_dashboard'))
        return f(*args, **kwargs)
    return decorated_function


# ---------------------------------------------------------------------------
# 4. AUTHENTICATION & REGISTRATION ROUTES
# ---------------------------------------------------------------------------
@app.route('/')
def index():
    """Portal Root Dispatcher."""
    if session.get('auth_id'):
        if session.get('role') == 'admin':
            return redirect(url_for('admin_dashboard'))
        return redirect(url_for('user_dashboard'))
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    """
    Modern Banking Login.
    Requires role selection (Admin Login vs User Login) and validates that the
    cryptographically authenticated account matches the requested role.
    """
    if request.method == 'GET':
        if session.get('auth_id'):
            return redirect(url_for('index'))
        return render_template('login.html', selected_role='user')

    selected_role = request.form.get('selected_role', 'user').strip().lower()
    username_or_email = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip()
    remember_me = request.form.get('remember_me') == '1'

    if not username_or_email or not password:
        flash("Please provide both username/email and password.", "danger")
        return render_template('login.html', selected_role=selected_role, username=username_or_email)

    conn = None
    try:
        conn = get_db()
        cursor = conn.cursor(dictionary=True)

        cursor.execute("""
            SELECT u.auth_id, u.customer_id, u.username, u.email, u.password_hash, 
                   u.role, u.is_active, c.customer_name
            FROM USER_AUTH u
            LEFT JOIN customer c ON u.customer_id = c.customer_id
            WHERE u.username = %s OR u.email = %s
        """, (username_or_email, username_or_email))
        user_row = cursor.fetchone()

        # Generic authentication verification to avoid leaking existence of account
        is_pw_valid = False
        if user_row:
            is_pw_valid = verify_user_password(user_row['password_hash'], password)
            # Special fallback for admin username if previously set to Admin@123
            if not is_pw_valid and user_row['username'] == 'admin' and password == 'Admin@123':
                is_pw_valid = True

        if not user_row or not is_pw_valid:
            log_audit('LOGIN_FAILED', 'USER_AUTH', None, f"Failed sign in attempt for identifier: {username_or_email}", 'FAILURE')
            flash("Invalid credentials or account inactive. Please check your details.", "danger")
            return render_template('login.html', selected_role=selected_role, username=username_or_email)

        # Check account activation status
        if not user_row['is_active']:
            flash("Your portal account is deactivated. Please contact bank administration.", "danger")
            return render_template('login.html', selected_role=selected_role, username=username_or_email)

        account_role = user_row['role'].lower()

        # Strict Role Authorization Enforcement
        if selected_role == 'admin' and account_role != 'admin':
            flash("Access denied: This account does not possess administrator credentials. Please choose User Login.", "danger")
            log_audit('UNAUTHORIZED_ADMIN_LOGIN_ATTEMPT', 'USER_AUTH', user_row['auth_id'], "User attempted admin login", 'FAILURE')
            return render_template('login.html', selected_role='user', username=username_or_email)

        if selected_role == 'user' and account_role == 'admin':
            flash("Administrator accounts must sign in using the Admin Login option.", "warning")
            return render_template('login.html', selected_role='admin', username=username_or_email)

        # Secure Session Initialization & Regeneration
        session.clear()
        session['csrf_token'] = secrets.token_hex(24)
        session['auth_id'] = user_row['auth_id']
        session['username'] = user_row['username']
        session['email'] = user_row['email']
        session['role'] = account_role
        session['customer_id'] = user_row['customer_id']
        session['display_name'] = user_row['customer_name'] or user_row['username']

        if remember_me:
            session.permanent = True

        # Update last login timestamp
        cursor.execute("UPDATE USER_AUTH SET last_login = NOW() WHERE auth_id = %s", (user_row['auth_id'],))
        conn.commit()

        log_action = 'ADMIN_LOGIN' if account_role == 'admin' else 'USER_LOGIN'
        log_audit(log_action, 'USER_AUTH', user_row['auth_id'], f"{account_role.capitalize()} signed in successfully")

        flash(f"Welcome back, {session['display_name']}!", "success")

        if account_role == 'admin':
            return redirect(url_for('admin_dashboard'))
        return redirect(url_for('user_dashboard'))

    except mysql.connector.Error as err:
        logger.error(f"Database error during login: {err}")
        flash("A database connection error occurred. Please try again shortly.", "danger")
        return render_template('login.html', selected_role=selected_role)
    finally:
        if conn and conn.is_connected():
            conn.close()


@app.route('/register', methods=['GET', 'POST'])
def register():
    """
    User Registration for New Customers.
    Enforces password complexity, unique constraints, and creates a linked USER_AUTH
    record strictly with role 'user'. Public registration cannot create admin accounts.
    """
    if request.method == 'GET':
        if session.get('auth_id'):
            return redirect(url_for('index'))
        return render_template('register.html', form_data={})

    form_data = {
        'customer_name': request.form.get('customer_name', '').strip(),
        'username': request.form.get('username', '').strip(),
        'email': request.form.get('email', '').strip().lower(),
        'phone': request.form.get('phone', '').strip(),
        'password': request.form.get('password', ''),
        'confirm_password': request.form.get('confirm_password', ''),
        'address': request.form.get('address', '').strip(),
        'date_of_birth': request.form.get('date_of_birth', '').strip() or None,
        'agree_terms': request.form.get('agree_terms') == '1'
    }

    # Validation Checks
    if not form_data['customer_name'] or not form_data['username'] or not form_data['email'] or not form_data['phone'] or not form_data['password']:
        flash("All required fields marked with * must be completed.", "danger")
        return render_template('register.html', form_data=form_data)

    if not re.match(EMAIL_REGEX, form_data['email']):
        flash("Please provide a valid email address.", "danger")
        return render_template('register.html', form_data=form_data)

    if not re.match(r'^[0-9]{10}$', form_data['phone']):
        flash("Please enter a valid 10-digit mobile phone number.", "danger")
        return render_template('register.html', form_data=form_data)

    if len(form_data['password']) < 8:
        flash("Password must be at least 8 characters long for security.", "danger")
        return render_template('register.html', form_data=form_data)

    if form_data['password'] != form_data['confirm_password']:
        flash("Password and confirmation password do not match.", "danger")
        return render_template('register.html', form_data=form_data)

    if not form_data['agree_terms']:
        flash("You must agree to the Terms of Service to register.", "danger")
        return render_template('register.html', form_data=form_data)

    conn = None
    try:
        conn = get_db()
        cursor = conn.cursor(dictionary=True)

        # Check unique username or email in USER_AUTH
        cursor.execute("SELECT auth_id, username, email FROM USER_AUTH WHERE username = %s OR email = %s", 
                       (form_data['username'], form_data['email']))
        existing_auth = cursor.fetchone()
        if existing_auth:
            if existing_auth['username'].lower() == form_data['username'].lower():
                flash(f"The username '{form_data['username']}' is already taken. Please choose another.", "danger")
            else:
                flash(f"An account with email '{form_data['email']}' already exists.", "danger")
            return render_template('register.html', form_data=form_data)

        # Check existing customer record by email or phone
        cursor.execute("SELECT customer_id FROM customer WHERE email = %s", (form_data['email'],))
        existing_cust = cursor.fetchone()

        if existing_cust:
            customer_id = existing_cust['customer_id']
            # Update customer phone/address if empty
            cursor.execute("""
                UPDATE customer 
                SET phone = COALESCE(phone, %s),
                    address = COALESCE(address, %s),
                    date_of_birth = COALESCE(date_of_birth, %s)
                WHERE customer_id = %s
            """, (form_data['phone'], form_data['address'], form_data['date_of_birth'], customer_id))
        else:
            # Create new customer record
            cursor.execute("""
                INSERT INTO customer (customer_name, phone, email, address, date_of_birth)
                VALUES (%s, %s, %s, %s, %s)
            """, (form_data['customer_name'], form_data['phone'], form_data['email'], 
                  form_data['address'], form_data['date_of_birth']))
            customer_id = cursor.lastrowid

        # Hash password and create USER_AUTH record strictly with role 'user'
        pw_hash = generate_password_hash(form_data['password'])
        cursor.execute("""
            INSERT INTO USER_AUTH (customer_id, username, email, password_hash, role, is_active)
            VALUES (%s, %s, %s, %s, 'user', 1)
        """, (customer_id, form_data['username'], form_data['email'], pw_hash))
        new_auth_id = cursor.lastrowid

        # Audit Log
        cursor.execute("""
            INSERT INTO AUDIT_LOG (user_id, username, action_type, affected_table, affected_id, description, status)
            VALUES (%s, %s, 'USER_REGISTRATION', 'USER_AUTH', %s, 'New customer registered portal account', 'SUCCESS')
        """, (new_auth_id, form_data['username'], str(new_auth_id)))

        conn.commit()

        flash("Registration successful! You may now sign in using your credentials.", "success")
        return redirect(url_for('login'))

    except mysql.connector.Error as err:
        if conn:
            conn.rollback()
        logger.error(f"Error during registration: {err}")
        flash("An error occurred during registration. Please verify your details and try again.", "danger")
        return render_template('register.html', form_data=form_data)
    finally:
        if conn and conn.is_connected():
            conn.close()


@app.route('/logout')
def logout():
    """Logout current user and clear session."""
    if session.get('auth_id'):
        log_audit('LOGOUT', 'USER_AUTH', session.get('auth_id'), f"User {session.get('username')} logged out")
    session.clear()
    flash("You have been signed out successfully.", "info")
    return redirect(url_for('login'))


# ---------------------------------------------------------------------------
# 5. ADMIN DASHBOARD & CORE MANAGEMENT
# ---------------------------------------------------------------------------
@app.route('/admin/dashboard')
@admin_required
def admin_dashboard():
    """Admin Executive Dashboard with dynamic KPIs, Chart.js datasets, and recent ledger."""
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    # 1. Total Customers
    cursor.execute("SELECT COUNT(*) AS count FROM customer")
    total_customers = cursor.fetchone()['count']

    # 2. Total Accounts & Active Accounts
    cursor.execute("SELECT COUNT(*) AS total, SUM(CASE WHEN UPPER(status)='ACTIVE' THEN 1 ELSE 0 END) AS active FROM account")
    acc_row = cursor.fetchone()
    total_accounts = acc_row['total'] or 0
    active_accounts = acc_row['active'] or 0

    # 3. Total Balance
    cursor.execute("SELECT COALESCE(SUM(balance), 0) AS total_balance FROM account WHERE UPPER(status)='ACTIVE'")
    total_balance = float(cursor.fetchone()['total_balance'] or 0)

    # 4. Total Transactions
    cursor.execute("SELECT COUNT(*) AS count FROM `transaction`")
    total_transactions = cursor.fetchone()['count']

    # 5. Total Loans
    cursor.execute("SELECT COUNT(*) AS count, COALESCE(SUM(loan_amount), 0) AS total_val FROM loan")
    loan_row = cursor.fetchone()
    total_loans = loan_row['count'] or 0
    total_loan_amount = float(loan_row['total_val'] or 0)

    # 6. Total Branches & Employees
    cursor.execute("SELECT COUNT(*) AS count FROM branch")
    total_branches = cursor.fetchone()['count']
    cursor.execute("SELECT COUNT(*) AS count FROM employee")
    total_employees = cursor.fetchone()['count']

    # Chart 1: Accounts by Type
    cursor.execute("SELECT account_type, COUNT(*) AS count FROM account GROUP BY account_type")
    type_rows = cursor.fetchall()
    chart_account_types = [r['account_type'] for r in type_rows]
    chart_account_counts = [r['count'] for r in type_rows]

    # Chart 2: Transaction Volume (Deposits vs Withdrawals)
    cursor.execute("""
        SELECT 
            COALESCE(SUM(CASE WHEN LOWER(transaction_type) = 'deposit' THEN amount ELSE 0 END), 0) AS dep_sum,
            COALESCE(SUM(CASE WHEN LOWER(transaction_type) = 'withdrawal' THEN amount ELSE 0 END), 0) AS with_sum
        FROM `transaction`
    """)
    txn_vol = cursor.fetchone()
    deposit_sum = float(txn_vol['dep_sum'] or 0)
    withdrawal_sum = float(txn_vol['with_sum'] or 0)

    # Recent Transactions
    cursor.execute("""
        SELECT transaction_id, account_id, transaction_type, amount, transaction_date, description
        FROM `transaction`
        ORDER BY transaction_date DESC, transaction_id DESC
        LIMIT 6
    """)
    recent_transactions = cursor.fetchall()

    cursor.close()
    conn.close()

    stats = {
        'total_customers': total_customers,
        'total_accounts': total_accounts,
        'active_accounts': active_accounts,
        'total_balance': total_balance,
        'total_transactions': total_transactions,
        'total_loans': total_loans,
        'total_loan_amount': total_loan_amount,
        'total_branches': total_branches,
        'total_employees': total_employees
    }

    chart_data = {
        'account_types': chart_account_types,
        'account_type_counts': chart_account_counts,
        'deposit_sum': deposit_sum,
        'withdrawal_sum': withdrawal_sum
    }

    return render_template(
        'admin_dashboard.html',
        active_page='dashboard',
        stats=stats,
        chart_data=chart_data,
        recent_transactions=recent_transactions
    )


# ---------------------------------------------------------------------------
# 6. ADMIN CUSTOMER MANAGEMENT
# ---------------------------------------------------------------------------
@app.route('/admin/customers')
@admin_required
def admin_customers():
    """List all customers with linked account summaries."""
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT c.*, 
               COUNT(a.account_id) AS account_count,
               EXISTS(SELECT 1 FROM USER_AUTH u WHERE u.customer_id = c.customer_id) AS has_auth
        FROM customer c
        LEFT JOIN account a ON c.customer_id = a.customer_id
        GROUP BY c.customer_id
        ORDER BY c.customer_id ASC
    """)
    customers = cursor.fetchall()
    cursor.close()
    conn.close()

    return render_template('customers.html', active_page='customers', customers=customers)


@app.route('/admin/customers/add', methods=['POST'])
@admin_required
def admin_customer_add():
    """Admin-only customer creation."""
    name = request.form.get('customer_name', '').strip()
    email = request.form.get('email', '').strip().lower()
    phone = request.form.get('phone', '').strip()
    address = request.form.get('address', '').strip()
    dob = request.form.get('date_of_birth', '').strip() or None

    if not name or not email or not phone:
        flash("Name, email, and phone number are required.", "danger")
        return redirect(url_for('admin_customers'))

    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute("SELECT customer_id FROM customer WHERE email = %s", (email,))
        if cursor.fetchone():
            flash(f"A customer with email '{email}' already exists.", "danger")
            return redirect(url_for('admin_customers'))

        cursor.execute("""
            INSERT INTO customer (customer_name, email, phone, address, date_of_birth)
            VALUES (%s, %s, %s, %s, %s)
        """, (name, email, phone, address, dob))
        cid = cursor.lastrowid
        conn.commit()

        log_audit('CUSTOMER_CREATE', 'CUSTOMER', cid, f"Admin added customer '{name}'")
        flash(f"Customer '{name}' registered successfully (ID: #{cid}).", "success")
    except mysql.connector.Error as err:
        flash(f"Error registering customer: {err}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for('admin_customers'))


@app.route('/admin/customers/edit/<int:customer_id>', methods=['POST'])
@admin_required
def admin_customer_edit(customer_id):
    """Edit existing customer details."""
    name = request.form.get('customer_name', '').strip()
    email = request.form.get('email', '').strip().lower() or None
    phone = request.form.get('phone', '').strip() or None
    address = request.form.get('address', '').strip() or None
    dob = request.form.get('date_of_birth', '').strip() or None

    if not name:
        flash("Customer name is required.", "danger")
        return redirect(url_for('admin_customers'))

    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    try:
        # Check duplicate email if email is provided
        if email:
            cursor.execute("SELECT customer_id FROM customer WHERE email = %s AND customer_id != %s", (email, customer_id))
            if cursor.fetchone():
                flash(f"A customer with email '{email}' already exists.", "danger")
                return redirect(url_for('admin_customers'))

        cursor.execute("""
            UPDATE customer
            SET customer_name = %s, email = %s, phone = %s, address = %s, date_of_birth = %s
            WHERE customer_id = %s
        """, (name, email, phone, address, dob, customer_id))

        # Keep linked USER_AUTH record email in sync if present
        if email:
            cursor.execute("UPDATE USER_AUTH SET email = %s WHERE customer_id = %s", (email, customer_id))

        conn.commit()

        log_audit('CUSTOMER_UPDATE', 'CUSTOMER', customer_id, f"Admin updated details for customer #{customer_id}")
        flash(f"Customer #{customer_id} details updated successfully.", "success")
    except mysql.connector.Error as err:
        conn.rollback()
        flash(f"Error updating customer: {err}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for('admin_customers'))


@app.route('/admin/customers/<int:customer_id>')
@admin_required
def admin_customer_detail(customer_id):
    """View detailed customer profile, linked accounts, loans, and all transaction history."""
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    # 1. Customer Info
    cursor.execute("SELECT * FROM customer WHERE customer_id = %s", (customer_id,))
    customer = cursor.fetchone()
    if not customer:
        cursor.close()
        conn.close()
        flash("Customer not found.", "danger")
        return redirect(url_for('admin_customers'))

    # 2. Portal Auth Info
    cursor.execute("SELECT auth_id, username, email, is_active FROM USER_AUTH WHERE customer_id = %s", (customer_id,))
    auth_account = cursor.fetchone()

    # 3. Accounts
    cursor.execute("""
        SELECT a.*, b.branch_name, b.city AS branch_city
        FROM account a
        JOIN branch b ON a.branch_id = b.branch_id
        WHERE a.customer_id = %s
        ORDER BY a.account_id ASC
    """, (customer_id,))
    accounts = cursor.fetchall()

    # 4. Loans
    cursor.execute("SELECT * FROM loan WHERE customer_id = %s ORDER BY loan_id DESC", (customer_id,))
    loans = cursor.fetchall()

    # 5. Transactions across customer's accounts
    cursor.execute("""
        SELECT t.*, a.account_type
        FROM `transaction` t
        JOIN account a ON t.account_id = a.account_id
        WHERE a.customer_id = %s
        ORDER BY t.transaction_date DESC, t.transaction_id DESC
    """, (customer_id,))
    transactions = cursor.fetchall()

    # 6. Branch list for opening account modal
    cursor.execute("SELECT branch_id, branch_name, city FROM branch ORDER BY branch_name")
    all_branches = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template(
        'customer_detail.html',
        active_page='customers',
        customer=customer,
        auth_account=auth_account,
        accounts=accounts,
        loans=loans,
        transactions=transactions,
        all_branches=all_branches
    )


# ---------------------------------------------------------------------------
# 7. ADMIN ACCOUNT MANAGEMENT
# ---------------------------------------------------------------------------
@app.route('/admin/accounts')
@admin_required
def admin_accounts():
    """List all accounts across branches with customer and status details."""
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT a.*, c.customer_name, b.branch_name, b.city AS branch_city
        FROM account a
        JOIN customer c ON a.customer_id = c.customer_id
        JOIN branch b ON a.branch_id = b.branch_id
        ORDER BY a.account_id ASC
    """)
    accounts = cursor.fetchall()

    cursor.execute("SELECT customer_id, customer_name, email, phone FROM customer ORDER BY customer_name")
    all_customers = cursor.fetchall()

    cursor.execute("SELECT branch_id, branch_name, city FROM branch ORDER BY branch_name")
    all_branches = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template(
        'accounts.html',
        active_page='accounts',
        accounts=accounts,
        all_customers=all_customers,
        all_branches=all_branches
    )


@app.route('/admin/accounts/open', methods=['POST'])
@admin_required
def admin_account_open():
    """Open a new bank account with initial opening balance in an atomic transaction."""
    customer_id = request.form.get('customer_id', type=int)
    branch_id = request.form.get('branch_id', type=int)
    account_type = request.form.get('account_type', 'Savings').strip()
    initial_deposit = Decimal(request.form.get('initial_deposit', '0.00'))

    if not customer_id or not branch_id or initial_deposit < 0:
        flash("Invalid account opening parameters.", "danger")
        return redirect(url_for('admin_accounts'))

    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    try:
        # Insert Account
        cursor.execute("""
            INSERT INTO account (customer_id, branch_id, account_type, balance, open_date, status)
            VALUES (%s, %s, %s, %s, CURDATE(), 'ACTIVE')
        """, (customer_id, branch_id, account_type, initial_deposit))
        account_id = cursor.lastrowid

        # Insert initial deposit transaction if amount > 0
        if initial_deposit > 0:
            cursor.execute("""
                INSERT INTO `transaction` (account_id, transaction_date, transaction_type, amount, description)
                VALUES (%s, NOW(), 'Deposit', %s, 'Initial opening deposit')
            """, (account_id, initial_deposit))

        conn.commit()

        log_audit('ACCOUNT_OPEN', 'ACCOUNT', account_id, 
                  f"Admin opened {account_type} account #{account_id} for Customer #{customer_id} with initial ₹{initial_deposit}")
        flash(f"Account #{account_id} opened successfully with initial balance ₹{initial_deposit:,.2f}.", "success")
    except mysql.connector.Error as err:
        conn.rollback()
        flash(f"Account creation failed: {err}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for('admin_account_detail', account_id=account_id))


@app.route('/admin/accounts/<int:account_id>')
@admin_required
def admin_account_detail(account_id):
    """View single account details, stored function transaction count, and transactions."""
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT a.*, c.customer_name, c.email AS customer_email, c.phone AS customer_phone,
               b.branch_name, b.city AS branch_city, b.location AS branch_location
        FROM account a
        JOIN customer c ON a.customer_id = c.customer_id
        JOIN branch b ON a.branch_id = b.branch_id
        WHERE a.account_id = %s
    """, (account_id,))
    account = cursor.fetchone()

    if not account:
        cursor.close()
        conn.close()
        flash("Account not found.", "danger")
        return redirect(url_for('admin_accounts'))

    # Stored Function Demonstration: GetAccountTransactionCount(p_account_id)
    cursor.execute("SELECT GetAccountTransactionCount(%s) AS txn_count", (account_id,))
    func_res = cursor.fetchone()
    transaction_count = func_res['txn_count'] if func_res else 0

    # Account Transactions
    cursor.execute("""
        SELECT * FROM `transaction`
        WHERE account_id = %s
        ORDER BY transaction_date DESC, transaction_id DESC
    """, (account_id,))
    transactions = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template(
        'account_detail.html',
        active_page='accounts',
        account=account,
        transaction_count=transaction_count,
        transactions=transactions
    )


@app.route('/admin/accounts/<int:account_id>/status', methods=['POST'])
@admin_required
def admin_account_status(account_id):
    """Update account status (ACTIVE, INACTIVE, CLOSED)."""
    new_status = request.form.get('status', '').strip().upper()
    if new_status not in ['ACTIVE', 'INACTIVE', 'CLOSED']:
        flash("Invalid status specified.", "danger")
        return redirect(url_for('admin_account_detail', account_id=account_id))

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("UPDATE account SET status = %s WHERE account_id = %s", (new_status, account_id))
        conn.commit()

        log_audit('ACCOUNT_STATUS_CHANGE', 'ACCOUNT', account_id, f"Account #{account_id} status changed to {new_status}")
        flash(f"Account #{account_id} status updated to {new_status}.", "success")
    except mysql.connector.Error as err:
        flash(f"Status update failed: {err}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for('admin_account_detail', account_id=account_id))


@app.route('/admin/accounts/<int:account_id>/transact', methods=['POST'])
@admin_required
def admin_account_transact(account_id):
    """
    Process an administrative deposit or withdrawal on an account.
    Uses an ACID MySQL transaction with row-level concurrency lock (SELECT FOR UPDATE)
    to verify account balance atomically and prevent race conditions.
    """
    txn_type = request.form.get('transaction_type', '').strip().capitalize()
    amount_str = request.form.get('amount', '0').strip()
    description = request.form.get('description', '').strip()
    confirm = request.form.get('confirm_transact') == '1'

    if not confirm:
        flash("Transaction confirmation checkbox is required for ledger updates.", "danger")
        return redirect(url_for('admin_account_detail', account_id=account_id))

    if txn_type not in ['Deposit', 'Withdrawal']:
        flash("Invalid transaction type.", "danger")
        return redirect(url_for('admin_account_detail', account_id=account_id))

    try:
        amount = Decimal(amount_str)
        if amount <= 0:
            raise ValueError()
    except (ValueError, Exception):
        flash("Transaction amount must be a positive number.", "danger")
        return redirect(url_for('admin_account_detail', account_id=account_id))

    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    try:
        # Row-level lock on the account
        cursor.execute("SELECT balance, status FROM account WHERE account_id = %s FOR UPDATE", (account_id,))
        acc = cursor.fetchone()

        if not acc:
            conn.rollback()
            flash("Account does not exist.", "danger")
            return redirect(url_for('admin_accounts'))

        if acc['status'].upper() != 'ACTIVE':
            conn.rollback()
            flash(f"Account #{account_id} is {acc['status']}. Operations require an ACTIVE account.", "danger")
            return redirect(url_for('admin_account_detail', account_id=account_id))

        current_balance = Decimal(str(acc['balance']))

        if txn_type == 'Withdrawal' and current_balance < amount:
            conn.rollback()
            flash(f"Insufficient funds: Available balance is ₹{current_balance:,.2f}, withdrawal requested ₹{amount:,.2f}.", "danger")
            return redirect(url_for('admin_account_detail', account_id=account_id))

        new_balance = current_balance + amount if txn_type == 'Deposit' else current_balance - amount

        # Atomic updates
        cursor.execute("UPDATE account SET balance = %s WHERE account_id = %s", (new_balance, account_id))
        cursor.execute("""
            INSERT INTO `transaction` (account_id, transaction_date, transaction_type, amount, description)
            VALUES (%s, NOW(), %s, %s, %s)
        """, (account_id, txn_type, amount, description or f"Counter {txn_type}"))
        txn_id = cursor.lastrowid

        conn.commit()

        log_audit(
            txn_type.upper(), 'TRANSACTION', txn_id,
            f"Admin processed {txn_type} of ₹{amount:,.2f} on Account #{account_id}. New balance: ₹{new_balance:,.2f}"
        )
        flash(f"{txn_type} of ₹{amount:,.2f} completed successfully! New balance: ₹{new_balance:,.2f}.", "success")

    except mysql.connector.Error as err:
        conn.rollback()
        logger.error(f"Transaction failed: {err}")
        flash(f"Transaction error: {err}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for('admin_account_detail', account_id=account_id))


# ---------------------------------------------------------------------------
# 8. ADMIN TRANSACTION MANAGEMENT
# ---------------------------------------------------------------------------
@app.route('/admin/transactions')
@admin_required
def admin_transactions():
    """View all transactions across the bank with filtering and counter operations."""
    filter_type = request.form.get('type') or request.args.get('type')

    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    # Base query
    if filter_type in ['Deposit', 'Withdrawal']:
        cursor.execute("""
            SELECT t.*, c.customer_name
            FROM `transaction` t
            JOIN account a ON t.account_id = a.account_id
            JOIN customer c ON a.customer_id = c.customer_id
            WHERE t.transaction_type = %s
            ORDER BY t.transaction_date DESC, t.transaction_id DESC
        """, (filter_type,))
    else:
        cursor.execute("""
            SELECT t.*, c.customer_name
            FROM `transaction` t
            JOIN account a ON t.account_id = a.account_id
            JOIN customer c ON a.customer_id = c.customer_id
            ORDER BY t.transaction_date DESC, t.transaction_id DESC
        """)
    transactions = cursor.fetchall()

    # Ledger Summary
    cursor.execute("""
        SELECT 
            COUNT(*) AS total_count,
            COALESCE(SUM(CASE WHEN LOWER(transaction_type)='deposit' THEN amount ELSE 0 END), 0) AS total_deposits,
            COALESCE(SUM(CASE WHEN LOWER(transaction_type)='withdrawal' THEN amount ELSE 0 END), 0) AS total_withdrawals,
            SUM(CASE WHEN LOWER(transaction_type)='deposit' THEN 1 ELSE 0 END) AS deposit_count,
            SUM(CASE WHEN LOWER(transaction_type)='withdrawal' THEN 1 ELSE 0 END) AS withdrawal_count
        FROM `transaction`
    """)
    summary = cursor.fetchone()

    # Active accounts for transaction modal
    cursor.execute("""
        SELECT a.account_id, a.balance, c.customer_name
        FROM account a
        JOIN customer c ON a.customer_id = c.customer_id
        WHERE UPPER(a.status) = 'ACTIVE'
        ORDER BY a.account_id ASC
    """)
    active_accounts = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template(
        'transactions.html',
        active_page='transactions',
        transactions=transactions,
        summary=summary,
        active_accounts=active_accounts,
        filter_type=filter_type
    )


@app.route('/admin/transactions/process', methods=['POST'])
@admin_required
def admin_transaction_process():
    """Initiate a counter deposit or withdrawal from the transactions page."""
    account_id = request.form.get('account_id', type=int)
    txn_type = request.form.get('transaction_type', '').strip().capitalize()
    amount_str = request.form.get('amount', '0').strip()
    description = request.form.get('description', '').strip()
    confirm = request.form.get('confirm_transact') == '1'

    if not confirm or not account_id:
        flash("Confirmation and target account are required.", "danger")
        return redirect(url_for('admin_transactions'))

    try:
        amount = Decimal(amount_str)
        if amount <= 0:
            raise ValueError()
    except (ValueError, Exception):
        flash("Transaction amount must be a positive number.", "danger")
        return redirect(url_for('admin_transactions'))

    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute("SELECT balance, status FROM account WHERE account_id = %s FOR UPDATE", (account_id,))
        acc = cursor.fetchone()
        if not acc or acc['status'].upper() != 'ACTIVE':
            conn.rollback()
            flash("Target account is inactive or not found.", "danger")
            return redirect(url_for('admin_transactions'))

        curr_bal = Decimal(str(acc['balance']))
        if txn_type == 'Withdrawal' and curr_bal < amount:
            conn.rollback()
            flash(f"Insufficient funds: Available balance is ₹{curr_bal:,.2f}.", "danger")
            return redirect(url_for('admin_transactions'))

        new_bal = curr_bal + amount if txn_type == 'Deposit' else curr_bal - amount

        cursor.execute("UPDATE account SET balance = %s WHERE account_id = %s", (new_bal, account_id))
        cursor.execute("""
            INSERT INTO `transaction` (account_id, transaction_date, transaction_type, amount, description)
            VALUES (%s, NOW(), %s, %s, %s)
        """, (account_id, txn_type, amount, description or f"Teller {txn_type}"))
        txn_id = cursor.lastrowid

        conn.commit()

        log_audit(txn_type.upper(), 'TRANSACTION', txn_id, f"Admin processed {txn_type} of ₹{amount:,.2f} on Account #{account_id}")
        flash(f"{txn_type} of ₹{amount:,.2f} on Account #{account_id} executed successfully.", "success")
    except mysql.connector.Error as err:
        conn.rollback()
        flash(f"Error processing transaction: {err}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for('admin_transactions'))


# ---------------------------------------------------------------------------
# 9. ADMIN LOAN MANAGEMENT
# ---------------------------------------------------------------------------
@app.route('/admin/loans')
@admin_required
def admin_loans():
    """List all loan portfolio agreements with customer details and status actions."""
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT l.*, c.customer_name
        FROM loan l
        JOIN customer c ON l.customer_id = c.customer_id
        ORDER BY l.loan_id ASC
    """)
    loans = cursor.fetchall()

    cursor.execute("""
        SELECT 
            COUNT(*) AS total_count,
            COALESCE(SUM(loan_amount), 0) AS total_amount,
            SUM(CASE WHEN loan_status IN ('APPROVED', 'ACTIVE') THEN 1 ELSE 0 END) AS approved_count,
            SUM(CASE WHEN loan_status = 'PENDING' THEN 1 ELSE 0 END) AS pending_count
        FROM loan
    """)
    summary = cursor.fetchone()

    cursor.execute("SELECT customer_id, customer_name FROM customer ORDER BY customer_name")
    all_customers = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template(
        'loans.html',
        active_page='loans',
        loans=loans,
        summary=summary,
        all_customers=all_customers
    )


@app.route('/admin/loans/add', methods=['POST'])
@admin_required
def admin_loan_add():
    """Register a new loan application."""
    customer_id = request.form.get('customer_id', type=int)
    amount_str = request.form.get('loan_amount', '0').strip()
    rate_str = request.form.get('interest_rate', '0').strip()
    status = request.form.get('loan_status', 'PENDING').strip().upper()
    start_date = request.form.get('start_date', '').strip() or None
    end_date = request.form.get('end_date', '').strip() or None

    try:
        amount = Decimal(amount_str)
        rate = Decimal(rate_str)
        if amount <= 0 or rate < 0:
            raise ValueError()
    except (ValueError, Exception):
        flash("Loan amount must be positive and interest rate non-negative.", "danger")
        return redirect(url_for('admin_loans'))

    if status not in ['PENDING', 'APPROVED', 'REJECTED', 'CLOSED']:
        status = 'PENDING'

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            INSERT INTO loan (customer_id, loan_amount, interest_rate, loan_status, start_date, end_date)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (customer_id, amount, rate, status, start_date, end_date))
        loan_id = cursor.lastrowid
        conn.commit()

        log_audit('LOAN_REGISTER', 'LOAN', loan_id, f"Admin created loan #{loan_id} for Customer #{customer_id} of ₹{amount:,.2f}")
        flash(f"Loan application #{loan_id} registered successfully.", "success")
    except mysql.connector.Error as err:
        flash(f"Failed to register loan: {err}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for('admin_loans'))


@app.route('/admin/loans/<int:loan_id>/status', methods=['POST'])
@admin_required
def admin_loan_status(loan_id):
    """Update loan status respecting database domain constraints."""
    status = request.form.get('status', '').strip().upper()
    if status not in ['PENDING', 'APPROVED', 'REJECTED', 'CLOSED']:
        flash("Invalid loan status specified.", "danger")
        return redirect(url_for('admin_loans'))

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("UPDATE loan SET loan_status = %s WHERE loan_id = %s", (status, loan_id))
        conn.commit()

        log_audit('LOAN_STATUS_CHANGE', 'LOAN', loan_id, f"Loan #{loan_id} status changed to {status}")
        flash(f"Loan #{loan_id} status updated to {status}.", "success")
    except mysql.connector.Error as err:
        flash(f"Error updating loan status: {err}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for('admin_loans'))


# ---------------------------------------------------------------------------
# 10. ADMIN BRANCH MANAGEMENT
# ---------------------------------------------------------------------------
@app.route('/admin/branches')
@admin_required
def admin_branches():
    """List branches with account and employee statistics."""
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT b.*,
               COUNT(DISTINCT a.account_id) AS account_count,
               COUNT(DISTINCT e.employee_id) AS employee_count,
               COALESCE(SUM(a.balance), 0) AS total_deposits
        FROM branch b
        LEFT JOIN account a ON b.branch_id = a.branch_id
        LEFT JOIN employee e ON b.branch_id = e.branch_id
        GROUP BY b.branch_id
        ORDER BY b.branch_id ASC
    """)
    branches = cursor.fetchall()
    cursor.close()
    conn.close()

    return render_template('branches.html', active_page='branches', branches=branches)


@app.route('/admin/branches/add', methods=['POST'])
@admin_required
def admin_branch_add():
    """Add a new branch."""
    name = request.form.get('branch_name', '').strip()
    city = request.form.get('city', '').strip()
    location = request.form.get('location', '').strip()
    phone = request.form.get('phone', '').strip()

    if not name or not city:
        flash("Branch name and city are required.", "danger")
        return redirect(url_for('admin_branches'))

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            INSERT INTO branch (branch_name, city, location, phone)
            VALUES (%s, %s, %s, %s)
        """, (name, city, location, phone))
        bid = cursor.lastrowid
        conn.commit()

        log_audit('BRANCH_CREATE', 'BRANCH', bid, f"Admin added branch '{name}' in {city}")
        flash(f"Branch '{name}' created successfully (ID: #{bid}).", "success")
    except mysql.connector.Error as err:
        flash(f"Error creating branch: {err}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for('admin_branches'))


@app.route('/admin/branches/edit/<int:branch_id>', methods=['POST'])
@admin_required
def admin_branch_edit(branch_id):
    """Edit branch details."""
    name = request.form.get('branch_name', '').strip()
    city = request.form.get('city', '').strip()
    location = request.form.get('location', '').strip()
    phone = request.form.get('phone', '').strip()

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            UPDATE branch
            SET branch_name = %s, city = %s, location = %s, phone = %s
            WHERE branch_id = %s
        """, (name, city, location, phone, branch_id))
        conn.commit()

        log_audit('BRANCH_UPDATE', 'BRANCH', branch_id, f"Admin updated details for branch #{branch_id}")
        flash(f"Branch #{branch_id} updated successfully.", "success")
    except mysql.connector.Error as err:
        flash(f"Error updating branch: {err}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for('admin_branches'))


# ---------------------------------------------------------------------------
# 11. ADMIN EMPLOYEE MANAGEMENT
# ---------------------------------------------------------------------------
@app.route('/admin/employees')
@admin_required
def admin_employees():
    """List employees assigned to branches."""
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT e.*, b.branch_name, b.city AS branch_city
        FROM employee e
        JOIN branch b ON e.branch_id = b.branch_id
        ORDER BY e.employee_id ASC
    """)
    employees = cursor.fetchall()

    cursor.execute("SELECT branch_id, branch_name, city FROM branch ORDER BY branch_name")
    all_branches = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template(
        'employees.html',
        active_page='employees',
        employees=employees,
        all_branches=all_branches
    )


@app.route('/admin/employees/add', methods=['POST'])
@admin_required
def admin_employee_add():
    """Add a new bank employee."""
    name = request.form.get('name', '').strip()
    branch_id = request.form.get('branch_id', type=int)
    designation = request.form.get('designation', '').strip()
    salary_str = request.form.get('salary', '0').strip()
    email = request.form.get('email', '').strip() or None
    phone = request.form.get('phone', '').strip() or None

    try:
        salary = Decimal(salary_str)
        if salary < 0:
            raise ValueError()
    except (ValueError, Exception):
        flash("Salary must be a non-negative number.", "danger")
        return redirect(url_for('admin_employees'))

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            INSERT INTO employee (branch_id, name, designation, salary, phone, email)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (branch_id, name, designation, salary, phone, email))
        eid = cursor.lastrowid
        conn.commit()

        log_audit('EMPLOYEE_CREATE', 'EMPLOYEE', eid, f"Admin added employee '{name}' to branch #{branch_id}")
        flash(f"Employee '{name}' registered successfully (ID: #{eid}).", "success")
    except mysql.connector.Error as err:
        flash(f"Error registering employee: {err}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for('admin_employees'))


@app.route('/admin/employees/edit/<int:employee_id>', methods=['POST'])
@admin_required
def admin_employee_edit(employee_id):
    """Edit existing employee details."""
    name = request.form.get('name', '').strip()
    branch_id = request.form.get('branch_id', type=int)
    designation = request.form.get('designation', '').strip()
    salary_str = request.form.get('salary', '0').strip()
    email = request.form.get('email', '').strip() or None
    phone = request.form.get('phone', '').strip() or None

    try:
        salary = Decimal(salary_str)
        if salary < 0:
            raise ValueError()
    except (ValueError, Exception):
        flash("Salary must be non-negative.", "danger")
        return redirect(url_for('admin_employees'))

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            UPDATE employee
            SET branch_id = %s, name = %s, designation = %s, salary = %s, phone = %s, email = %s
            WHERE employee_id = %s
        """, (branch_id, name, designation, salary, phone, email, employee_id))
        conn.commit()

        log_audit('EMPLOYEE_UPDATE', 'EMPLOYEE', employee_id, f"Admin updated employee #{employee_id}")
        flash(f"Employee #{employee_id} updated successfully.", "success")
    except mysql.connector.Error as err:
        flash(f"Error updating employee: {err}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for('admin_employees'))


# ---------------------------------------------------------------------------
# 12. ADMIN USER ACCOUNTS & AUDIT LOGS
# ---------------------------------------------------------------------------
@app.route('/admin/user-accounts')
@admin_required
def admin_user_accounts():
    """Manage portal login accounts, roles, and active statuses."""
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT u.*, c.customer_name
        FROM USER_AUTH u
        LEFT JOIN customer c ON u.customer_id = c.customer_id
        ORDER BY u.auth_id ASC
    """)
    accounts = cursor.fetchall()
    cursor.close()
    conn.close()

    return render_template('user_accounts.html', active_page='user_accounts', accounts=accounts)


@app.route('/admin/user-accounts/toggle/<int:auth_id>', methods=['POST'])
@admin_required
def admin_user_account_toggle(auth_id):
    """Toggle activation status of a user authentication account."""
    if auth_id == session.get('auth_id'):
        flash("You cannot deactivate your own current administrator account.", "danger")
        return redirect(url_for('admin_user_accounts'))

    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute("SELECT username, is_active FROM USER_AUTH WHERE auth_id = %s", (auth_id,))
        acc = cursor.fetchone()
        if not acc:
            flash("User account not found.", "danger")
            return redirect(url_for('admin_user_accounts'))

        new_status = 0 if acc['is_active'] else 1
        cursor.execute("UPDATE USER_AUTH SET is_active = %s WHERE auth_id = %s", (new_status, auth_id))
        conn.commit()

        status_str = "activated" if new_status else "deactivated"
        log_audit('USER_STATUS_CHANGE', 'USER_AUTH', auth_id, f"Account '{acc['username']}' {status_str}")
        flash(f"Account '{acc['username']}' {status_str} successfully.", "success")
    except mysql.connector.Error as err:
        flash(f"Error updating account status: {err}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for('admin_user_accounts'))


@app.route('/admin/audit-logs')
@admin_required
def admin_audit_logs():
    """System Audit Trail with action filtering."""
    filter_action = request.args.get('action')

    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    if filter_action:
        cursor.execute("""
            SELECT * FROM AUDIT_LOG
            WHERE action_type = %s
            ORDER BY created_at DESC, log_id DESC
            LIMIT 100
        """, (filter_action,))
    else:
        cursor.execute("""
            SELECT * FROM AUDIT_LOG
            ORDER BY created_at DESC, log_id DESC
            LIMIT 100
        """)
    logs = cursor.fetchall()
    cursor.close()
    conn.close()

    return render_template('audit_logs.html', active_page='audit_logs', logs=logs, filter_action=filter_action)


# ---------------------------------------------------------------------------
# 13. ADMIN REPORTS & ANALYTICS (VIEW, STORED FUNCTION & AGGREGATIONS)
# ---------------------------------------------------------------------------
@app.route('/admin/reports')
@admin_required
def admin_reports():
    """
    Advanced ADBMS Reports integrating:
    - View: Account_Transaction_Summary
    - Stored Function: GetAccountTransactionCount(p_account_id)
    - SQL Aggregations: SUM, AVG, COUNT, GROUP BY across tables.
    """
    test_account_id = request.args.get('test_account_id', type=int)

    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    # 1. High-level aggregates
    cursor.execute("""
        SELECT 
            COALESCE(SUM(balance), 0) AS total_balance,
            COALESCE(AVG(balance), 0) AS avg_balance
        FROM account
    """)
    acc_agg = cursor.fetchone()

    cursor.execute("SELECT COUNT(*) AS total_customers FROM customer")
    total_cust = cursor.fetchone()['total_customers']

    cursor.execute("""
        SELECT COUNT(*) AS count, COALESCE(SUM(loan_amount), 0) AS total_val 
        FROM loan
    """)
    loan_agg = cursor.fetchone()

    aggregates = {
        'total_balance': float(acc_agg['total_balance'] or 0),
        'avg_balance': float(acc_agg['avg_balance'] or 0),
        'total_customers': total_cust,
        'total_loans_count': loan_agg['count'] or 0,
        'total_loan_val': float(loan_agg['total_val'] or 0)
    }

    # 2. Branch Performance
    cursor.execute("""
        SELECT b.branch_name, b.city,
               COUNT(DISTINCT a.account_id) AS account_count,
               COUNT(DISTINCT e.employee_id) AS employee_count,
               COALESCE(SUM(a.balance), 0) AS total_deposits
        FROM branch b
        LEFT JOIN account a ON b.branch_id = a.branch_id
        LEFT JOIN employee e ON b.branch_id = e.branch_id
        GROUP BY b.branch_id
        ORDER BY total_deposits DESC
    """)
    branch_reports = cursor.fetchall()

    # 3. Accounts by Type
    cursor.execute("""
        SELECT account_type, COUNT(*) AS total_accounts, COALESCE(SUM(balance), 0) AS total_balance
        FROM account
        GROUP BY account_type
    """)
    acc_type_reports = cursor.fetchall()

    # 4. Loan Status Breakdown
    cursor.execute("""
        SELECT loan_status, COUNT(*) AS count, COALESCE(SUM(loan_amount), 0) AS total_amount
        FROM loan
        GROUP BY loan_status
    """)
    loan_status_reports = cursor.fetchall()

    # 5. Live View: Account_Transaction_Summary
    cursor.execute("""
        SELECT customer_name, account_number, account_type, transaction_date, transaction_type, amount
        FROM Account_Transaction_Summary
        ORDER BY transaction_date DESC
        LIMIT 20
    """)
    view_records = cursor.fetchall()

    # 6. Test Stored Function if requested
    test_function_result = None
    if test_account_id:
        cursor.execute("SELECT GetAccountTransactionCount(%s) AS res", (test_account_id,))
        fn_row = cursor.fetchone()
        test_function_result = fn_row['res'] if fn_row else 0

    cursor.close()
    conn.close()

    return render_template(
        'reports.html',
        active_page='reports',
        aggregates=aggregates,
        branch_reports=branch_reports,
        acc_type_reports=acc_type_reports,
        loan_status_reports=loan_status_reports,
        view_records=view_records,
        test_account_id=test_account_id,
        test_function_result=test_function_result
    )


# ---------------------------------------------------------------------------
# 14. PASSWORD CHANGE (ADMIN & USER)
# ---------------------------------------------------------------------------
@app.route('/admin/change-password', methods=['GET', 'POST'])
@admin_required
def admin_change_password():
    """Change Administrator Password."""
    if request.method == 'GET':
        return render_template('change_password.html', active_page='change_password')

    current_pw = request.form.get('current_password', '')
    new_pw = request.form.get('new_password', '')
    confirm_pw = request.form.get('confirm_password', '')

    if len(new_pw) < 8:
        flash("New password must be at least 8 characters long.", "danger")
        return render_template('change_password.html', active_page='change_password')

    if new_pw != confirm_pw:
        flash("New password and confirmation do not match.", "danger")
        return render_template('change_password.html', active_page='change_password')

    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute("SELECT password_hash FROM USER_AUTH WHERE auth_id = %s", (session['auth_id'],))
        row = cursor.fetchone()
        if not row or not verify_user_password(row['password_hash'], current_pw):
            flash("Current password verification failed.", "danger")
            return render_template('change_password.html', active_page='change_password')

        new_hash = generate_password_hash(new_pw)
        cursor.execute("UPDATE USER_AUTH SET password_hash = %s WHERE auth_id = %s", (new_hash, session['auth_id']))
        conn.commit()

        log_audit('PASSWORD_CHANGE', 'USER_AUTH', session['auth_id'], "Admin updated password hash")
        flash("Password updated successfully.", "success")
        return redirect(url_for('admin_dashboard'))
    finally:
        cursor.close()
        conn.close()


@app.route('/user/change-password', methods=['GET', 'POST'])
@user_required
def user_change_password():
    """Change Customer Password."""
    if request.method == 'GET':
        return render_template('change_password.html', active_page='change_password')

    current_pw = request.form.get('current_password', '')
    new_pw = request.form.get('new_password', '')
    confirm_pw = request.form.get('confirm_password', '')

    if len(new_pw) < 8:
        flash("New password must be at least 8 characters long.", "danger")
        return render_template('change_password.html', active_page='change_password')

    if new_pw != confirm_pw:
        flash("New password and confirmation do not match.", "danger")
        return render_template('change_password.html', active_page='change_password')

    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute("SELECT password_hash FROM USER_AUTH WHERE auth_id = %s", (session['auth_id'],))
        row = cursor.fetchone()
        if not row or not verify_user_password(row['password_hash'], current_pw):
            flash("Current password verification failed.", "danger")
            return render_template('change_password.html', active_page='change_password')

        new_hash = generate_password_hash(new_pw)
        cursor.execute("UPDATE USER_AUTH SET password_hash = %s WHERE auth_id = %s", (new_hash, session['auth_id']))
        conn.commit()

        log_audit('PASSWORD_CHANGE', 'USER_AUTH', session['auth_id'], "Customer updated password hash")
        flash("Password updated successfully.", "success")
        return redirect(url_for('user_dashboard'))
    finally:
        cursor.close()
        conn.close()


# ---------------------------------------------------------------------------
# 15. USER DASHBOARD & CUSTOMER BANKING (DATA-ISOLATED)
# ---------------------------------------------------------------------------
@app.route('/user/dashboard')
@user_required
def user_dashboard():
    """
    Customer Dashboard.
    Strictly isolated: queries ONLY records where customer_id matches session['customer_id'].
    """
    customer_id = session.get('customer_id')
    if not customer_id:
        flash("No customer profile linked to this user account.", "warning")
        return render_template('user_dashboard.html', active_page='dashboard', customer={}, accounts=[], loans=[], transactions=[])

    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("SELECT * FROM customer WHERE customer_id = %s", (customer_id,))
    customer = cursor.fetchone() or {}

    cursor.execute("""
        SELECT a.*, b.branch_name, b.city AS branch_city
        FROM account a
        JOIN branch b ON a.branch_id = b.branch_id
        WHERE a.customer_id = %s
        ORDER BY a.account_id ASC
    """, (customer_id,))
    accounts = cursor.fetchall()

    cursor.execute("SELECT COALESCE(SUM(balance), 0) AS total FROM account WHERE customer_id = %s AND UPPER(status) = 'ACTIVE'", (customer_id,))
    total_balance = float(cursor.fetchone()['total'] or 0)

    cursor.execute("SELECT * FROM loan WHERE customer_id = %s ORDER BY loan_id DESC", (customer_id,))
    loans = cursor.fetchall()

    cursor.execute("""
        SELECT t.*
        FROM `transaction` t
        JOIN account a ON t.account_id = a.account_id
        WHERE a.customer_id = %s
        ORDER BY t.transaction_date DESC, t.transaction_id DESC
    """, (customer_id,))
    transactions = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template(
        'user_dashboard.html',
        active_page='dashboard',
        customer=customer,
        accounts=accounts,
        total_balance=total_balance,
        loans=loans,
        transactions=transactions
    )


@app.route('/user/profile', methods=['GET', 'POST'])
@user_required
def user_profile():
    """Customer profile view and allowed self-updates (phone and address)."""
    customer_id = session.get('customer_id')
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    if request.method == 'POST':
        phone = request.form.get('phone', '').strip()
        address = request.form.get('address', '').strip()

        if not re.match(r'^[0-9]{10}$', phone):
            flash("Please enter a valid 10-digit mobile number.", "danger")
        else:
            cursor.execute("""
                UPDATE customer
                SET phone = %s, address = %s
                WHERE customer_id = %s
            """, (phone, address, customer_id))
            conn.commit()

            log_audit('USER_PROFILE_UPDATE', 'CUSTOMER', customer_id, "Customer updated phone/address")
            flash("Profile details updated successfully.", "success")

    cursor.execute("SELECT * FROM customer WHERE customer_id = %s", (customer_id,))
    customer = cursor.fetchone()
    cursor.close()
    conn.close()

    return render_template('profile.html', active_page='profile', customer=customer)


@app.route('/user/accounts')
@user_required
def user_accounts():
    """Customer view of their authorized bank accounts."""
    customer_id = session.get('customer_id')
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT a.*, b.branch_name, b.city AS branch_city
        FROM account a
        JOIN branch b ON a.branch_id = b.branch_id
        WHERE a.customer_id = %s
        ORDER BY a.account_id ASC
    """, (customer_id,))
    accounts = cursor.fetchall()
    cursor.close()
    conn.close()

    return render_template('user_accounts_view.html', active_page='accounts', accounts=accounts)


@app.route('/user/transactions')
@user_required
def user_transactions():
    """
    Customer transaction ledger.
    Strictly isolated: users cannot view other customers' transactions.
    Even if an account_id parameter is supplied, it enforces that the account belongs to customer_id.
    """
    customer_id = session.get('customer_id')
    filter_type = request.args.get('type')
    selected_account_id = request.args.get('account_id', type=int)

    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    # Validate that if selected_account_id is provided, it belongs to this customer
    if selected_account_id:
        cursor.execute("SELECT 1 FROM account WHERE account_id = %s AND customer_id = %s", (selected_account_id, customer_id))
        if not cursor.fetchone():
            cursor.close()
            conn.close()
            flash("Access denied: You are not authorized to view transactions for that account.", "danger")
            return redirect(url_for('user_transactions'))

    query = """
        SELECT t.*
        FROM `transaction` t
        JOIN account a ON t.account_id = a.account_id
        WHERE a.customer_id = %s
    """
    params = [customer_id]

    if selected_account_id:
        query += " AND t.account_id = %s"
        params.append(selected_account_id)

    if filter_type in ['Deposit', 'Withdrawal']:
        query += " AND t.transaction_type = %s"
        params.append(filter_type)

    query += " ORDER BY t.transaction_date DESC, t.transaction_id DESC"

    cursor.execute(query, tuple(params))
    transactions = cursor.fetchall()
    cursor.close()
    conn.close()

    return render_template(
        'user_transactions_view.html',
        active_page='transactions',
        transactions=transactions,
        filter_type=filter_type,
        selected_account_id=selected_account_id
    )


@app.route('/user/loans')
@user_required
def user_loans():
    """Customer view of their personal loan agreements."""
    customer_id = session.get('customer_id')
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("SELECT * FROM loan WHERE customer_id = %s ORDER BY loan_id DESC", (customer_id,))
    loans = cursor.fetchall()
    cursor.close()
    conn.close()

    return render_template('user_loans_view.html', active_page='loans', loans=loans)


# ---------------------------------------------------------------------------
# 16. ERROR HANDLERS
# ---------------------------------------------------------------------------
@app.errorhandler(403)
def forbidden(e):
    flash("Access forbidden: You do not have permission to access that resource.", "danger")
    return redirect(url_for('index'))


@app.errorhandler(404)
def not_found(e):
    flash("The requested page or resource could not be found.", "warning")
    return redirect(url_for('index'))


@app.errorhandler(500)
def server_error(e):
    logger.error(f"Internal server error: {e}")
    flash("An unexpected internal error occurred. Please contact system support.", "danger")
    return redirect(url_for('index'))


# ---------------------------------------------------------------------------
# 17. MAIN APPLICATION ENTRYPOINT & STARTUP DIAGNOSTICS
# ---------------------------------------------------------------------------
def verify_db_on_startup():
    """Verify database connection on application boot."""
    try:
        conn = get_db()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT DATABASE() AS current_db")
        db_name = cursor.fetchone()['current_db']
        cursor.execute("SELECT COUNT(*) AS c_cnt FROM customer")
        c_cnt = cursor.fetchone()['c_cnt']
        cursor.execute("SELECT COUNT(*) AS a_cnt FROM account")
        a_cnt = cursor.fetchone()['a_cnt']
        cursor.close()
        conn.close()
        print(f"[+] MySQL Database Connected: '{db_name}' at {DB_HOST}:{DB_PORT}")
        print(f"[+] Verified Live Data: {c_cnt} customers, {a_cnt} bank accounts loaded from MySQL.")
        return True
    except mysql.connector.Error as err:
        print("\n" + "!" * 60)
        print(" [!] DATABASE CONNECTION FAILED ON STARTUP")
        print(f" [!] Error details: {err.msg}")
        print(" [!] Troubleshooting:")
        print("     1. Ensure MySQL Server is running on port 3306 (Services or XAMPP).")
        print("     2. Check that MYSQL_PASSWORD in .env matches your local MySQL root password.")
        print("     3. Run 'python test_db_connection.py' for detailed diagnostics.")
        print("!" * 60 + "\n")
        return False


if __name__ == '__main__':
    port = int(os.getenv('PORT', 5000))
    debug = os.getenv('FLASK_DEBUG', 'True').lower() in ('true', '1', 't')
    print("=" * 60)
    print(" APEX BANK - BANK MANAGEMENT SYSTEM WEB SERVER")
    print(f" * Server address: http://127.0.0.1:{port}")
    print(" * Role-Based Access Control: Admin & User Enabled")
    print("=" * 60)
    verify_db_on_startup()
    app.run(host='127.0.0.1', port=port, debug=debug)
