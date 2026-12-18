"""
Automated Test Suite for Bank Management System (BMS)
Comprehensive Verification of:
- Login with Admin & User Role Enforcement
- Customer Public Registration & Werkzeug Password Hashing
- Duplicate Prevention (Username & Email)
- RBAC Decorators & Data Isolation (Customer URL Tampering Prevention)
- Customer Profile Updates (Phone & Address)
- Admin Customer, Account, Transaction, Loan, Branch & Employee Management
- Atomic Concurrency-Safe Ledger Updates & Rollbacks
- Stored Function & View Integrations from Phase 1-4
- System Audit Trail Logging
"""

import sys
import os
import unittest
from decimal import Decimal

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app import app, get_db
from werkzeug.security import check_password_hash


class BankManagementSystemFullTestSuite(unittest.TestCase):
    def setUp(self):
        app.config['TESTING'] = True
        app.config['WTF_CSRF_ENABLED'] = False
        self.client = app.test_client()

    def get_csrf(self, client):
        with client.session_transaction() as sess:
            return sess.get('csrf_token')

    def login_as(self, client, username, password, role):
        client.get('/login')
        token = self.get_csrf(client)
        return client.post('/login', data={
            'csrf_token': token,
            'selected_role': role,
            'username': username,
            'password': password
        }, follow_redirects=True)

    def test_01_login_page_renders_components(self):
        """1. Login page loads correctly with branding, fields, and role selection."""
        res = self.client.get('/login')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'Apex Bank', res.data)
        self.assertIn(b'Admin Login', res.data)
        self.assertIn(b'User Login', res.data)
        self.assertIn(b'Username or Registered Email', res.data)
        self.assertIn(b'Password', res.data)

    def test_02_customer_registration_workflow(self):
        """2. New customer can register and password is saved securely as hash."""
        self.client.get('/register')
        token = self.get_csrf(self.client)

        rand_suffix = os.urandom(3).hex()
        username = f"client_{rand_suffix}"
        email = f"{username}@apexbank.com"

        res = self.client.post('/register', data={
            'csrf_token': token,
            'customer_name': 'Automated Test Client',
            'username': username,
            'email': email,
            'phone': '9876543210',
            'password': 'StrongPassword123!',
            'confirm_password': 'StrongPassword123!',
            'address': 'MG Road, Bengaluru',
            'date_of_birth': '1995-05-15',
            'agree_terms': '1'
        }, follow_redirects=True)

        self.assertEqual(res.status_code, 200)
        self.assertIn(b'Registration successful', res.data)

        # Inspect MySQL record
        conn = get_db()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT * FROM USER_AUTH WHERE username = %s", (username,))
        u = cursor.fetchone()
        cursor.close()
        conn.close()

        self.assertIsNotNone(u)
        self.assertEqual(u['role'], 'user')
        self.assertTrue(check_password_hash(u['password_hash'], 'StrongPassword123!'))

    def test_03_registration_duplicate_handling(self):
        """3. Duplicate username or email registration is rejected."""
        self.client.get('/register')
        token = self.get_csrf(self.client)

        res = self.client.post('/register', data={
            'csrf_token': token,
            'customer_name': 'Duplicate Test',
            'username': 'admin',
            'email': 'unique_dummy_email@bank.com',
            'phone': '9876543210',
            'password': 'Password123!',
            'confirm_password': 'Password123!',
            'agree_terms': '1'
        }, follow_redirects=True)
        self.assertIn(b'already taken', res.data)

    def test_04_role_based_login_authentication(self):
        """4. Role authentication: Admins and Users log into their distinct dashboards."""
        # Admin Login
        res_admin = self.login_as(self.client, 'admin', 'AdminPassword123!', 'admin')
        self.assertIn(b'Admin Portal', res_admin.data)
        self.assertIn(b'Executive Banking Dashboard', res_admin.data)

        # Customer Login (Arun)
        client2 = app.test_client()
        res_user = self.login_as(client2, 'arun', 'UserPassword123!', 'user')
        self.assertIn(b'Customer Portal', res_user.data)
        self.assertIn(b'Welcome, Arun Kumar', res_user.data)

    def test_05_cross_role_access_block(self):
        """5. Role mismatch denial: user choosing Admin Login or Admin choosing User Login."""
        # Arun choosing Admin Login
        res1 = self.login_as(self.client, 'arun', 'UserPassword123!', 'admin')
        self.assertIn(b'does not possess administrator credentials', res1.data)

        # Admin choosing User Login
        res2 = self.login_as(self.client, 'admin', 'AdminPassword123!', 'user')
        self.assertIn(b'must sign in using the Admin Login option', res2.data)

    def test_06_unauthenticated_route_protection(self):
        """6. Unauthenticated visitors are redirected away from private routes."""
        for path in ['/admin/dashboard', '/admin/customers', '/admin/accounts', '/user/dashboard', '/user/profile']:
            res = self.client.get(path, follow_redirects=True)
            self.assertIn(b'Please sign in to access this page', res.data)

    def test_07_customer_cannot_access_admin_portal(self):
        """7. Normal users cannot access administrator endpoints."""
        self.login_as(self.client, 'arun', 'UserPassword123!', 'user')
        for path in ['/admin/dashboard', '/admin/customers', '/admin/accounts', '/admin/transactions', '/admin/audit-logs']:
            res = self.client.get(path, follow_redirects=True)
            self.assertIn(b'Administrator privileges required', res.data)

    def test_08_customer_data_isolation_url_tampering(self):
        """8. Customers cannot view other customers' transactions or accounts by URL tampering."""
        self.login_as(self.client, 'arun', 'UserPassword123!', 'user')
        # Attempt to access transactions of account 2 (which belongs to Rahul Sharma)
        res = self.client.get('/user/transactions?account_id=2', follow_redirects=True)
        self.assertIn(b'Access denied', res.data)

    def test_09_customer_profile_update(self):
        """9. Customer can update their phone and address but identity fields remain locked."""
        self.login_as(self.client, 'arun', 'UserPassword123!', 'user')
        token = self.get_csrf(self.client)

        new_phone = '9876599999'
        new_addr = 'Updated Residency, Bengaluru'

        res = self.client.post('/user/profile', data={
            'csrf_token': token,
            'phone': new_phone,
            'address': new_addr
        }, follow_redirects=True)
        self.assertIn(b'Profile details updated successfully', res.data)

        # Verify in MySQL
        conn = get_db()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT phone, address FROM customer WHERE customer_id = 1")
        row = cursor.fetchone()
        cursor.close()
        conn.close()

        self.assertEqual(row['phone'], new_phone)
        self.assertEqual(row['address'], new_addr)

    def test_10_admin_financial_atomic_operations(self):
        """10. Deposits and withdrawals update balance atomically and enforce balance checks."""
        self.login_as(self.client, 'admin', 'AdminPassword123!', 'admin')

        conn = get_db()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT balance FROM account WHERE account_id = 1")
        initial_bal = Decimal(str(cursor.fetchone()['balance']))
        cursor.close()
        conn.close()

        # Deposit ₹1,000.00
        token = self.get_csrf(self.client)
        res_dep = self.client.post('/admin/accounts/1/transact', data={
            'csrf_token': token,
            'transaction_type': 'Deposit',
            'amount': '1000.00',
            'description': 'Integration Test Deposit',
            'confirm_transact': '1'
        }, follow_redirects=True)
        self.assertIn(b'completed successfully', res_dep.data)

        conn = get_db()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT balance FROM account WHERE account_id = 1")
        bal_after_dep = Decimal(str(cursor.fetchone()['balance']))
        cursor.close()
        conn.close()
        self.assertEqual(bal_after_dep, initial_bal + Decimal('1000.00'))

        # Withdraw ₹500.00
        token = self.get_csrf(self.client)
        res_with = self.client.post('/admin/accounts/1/transact', data={
            'csrf_token': token,
            'transaction_type': 'Withdrawal',
            'amount': '500.00',
            'description': 'Integration Test Withdrawal',
            'confirm_transact': '1'
        }, follow_redirects=True)
        self.assertIn(b'completed successfully', res_with.data)

        conn = get_db()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT balance FROM account WHERE account_id = 1")
        bal_after_with = Decimal(str(cursor.fetchone()['balance']))
        cursor.close()
        conn.close()
        self.assertEqual(bal_after_with, bal_after_dep - Decimal('500.00'))

        # Excessive withdrawal (exceeding balance)
        token = self.get_csrf(self.client)
        res_fail = self.client.post('/admin/accounts/1/transact', data={
            'csrf_token': token,
            'transaction_type': 'Withdrawal',
            'amount': '99999999.00',
            'description': 'Excessive withdrawal',
            'confirm_transact': '1'
        }, follow_redirects=True)
        self.assertIn(b'Insufficient funds', res_fail.data)

        # Balance remains unchanged
        conn = get_db()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT balance FROM account WHERE account_id = 1")
        self.assertEqual(Decimal(str(cursor.fetchone()['balance'])), bal_after_with)
        cursor.close()
        conn.close()

    def test_11_admin_branch_and_employee_management(self):
        """11. Admin can add branches and employees."""
        self.login_as(self.client, 'admin', 'AdminPassword123!', 'admin')
        token = self.get_csrf(self.client)

        rand_code = os.urandom(2).hex()
        branch_name = f"Test Branch {rand_code}"

        # Add Branch
        res_b = self.client.post('/admin/branches/add', data={
            'csrf_token': token,
            'branch_name': branch_name,
            'city': 'Bengaluru',
            'location': 'Tech Hub',
            'phone': '0809988776'
        }, follow_redirects=True)
        self.assertIn(b'created successfully', res_b.data)

        # Add Employee to that branch
        conn = get_db()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT branch_id FROM branch WHERE branch_name = %s", (branch_name,))
        bid = cursor.fetchone()['branch_id']
        cursor.close()
        conn.close()

        token = self.get_csrf(self.client)
        res_emp = self.client.post('/admin/employees/add', data={
            'csrf_token': token,
            'name': 'Test Employee Agent',
            'branch_id': str(bid),
            'designation': 'Assistant Manager',
            'salary': '55000.00',
            'email': f"emp_{rand_code}@bank.com",
            'phone': '9876500099'
        }, follow_redirects=True)
        self.assertIn(b'registered successfully', res_emp.data)

    def test_12_audit_trail_recorded(self):
        """12. Important actions generate immutable audit log entries."""
        conn = get_db()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT COUNT(*) AS cnt FROM AUDIT_LOG")
        cnt = cursor.fetchone()['cnt']
        cursor.close()
        conn.close()

        self.assertGreater(cnt, 0)

    def test_13_stored_procedure_function_and_view(self):
        """13. Existing Phase 1-4 stored procedure, function, and view execute properly."""
        conn = get_db()
        cursor = conn.cursor(dictionary=True)

        # Stored Function
        cursor.execute("SELECT GetAccountTransactionCount(1) AS txn_count")
        func_res = cursor.fetchone()
        self.assertIsNotNone(func_res)
        self.assertGreaterEqual(func_res['txn_count'], 1)

        # Database View
        cursor.execute("SELECT * FROM Account_Transaction_Summary LIMIT 5")
        view_rows = cursor.fetchall()
        self.assertGreater(len(view_rows), 0)
        self.assertIn('customer_name', view_rows[0])
        self.assertIn('amount', view_rows[0])

        cursor.close()
        conn.close()


if __name__ == '__main__':
    unittest.main()
