
import json
import os
import hashlib
import hmac
import secrets
from pathlib import Path

import streamlit as st


PROJECT_DIR = Path(__file__).resolve().parent.parent
USER_FILE = PROJECT_DIR / "config" / "users.json"


def load_users():

    if not USER_FILE.exists():
        return {}

    try:
        with open(USER_FILE, "r", encoding="utf-8") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError):
        return {}


def save_users(users):

    USER_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(USER_FILE, "w", encoding="utf-8") as file:
        json.dump(users, file, indent=4)


def hash_password(password, salt=None):

    if salt is None:
        salt = secrets.token_hex(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        200000
    ).hex()

    return salt, password_hash


def verify_password(password, salt, stored_hash):

    _, entered_hash = hash_password(password, salt)

    return hmac.compare_digest(entered_hash, stored_hash)


def show_access_control():

    st.header("AEGIS AI - Secure Access Control")

    users = load_users()

    if not users:

        st.subheader("Create First Administrator")

        with st.form("initial_admin_form"):

            username = st.text_input("Admin Username")
            password = st.text_input(
                "Admin Password",
                type="password"
            )
            confirm = st.text_input(
                "Confirm Password",
                type="password"
            )

            submitted = st.form_submit_button(
                "Create Administrator"
            )

            if submitted:

                if not username.strip():
                    st.error("Username is required.")

                elif len(password) < 12:
                    st.error(
                        "Password must contain at least 12 characters."
                    )

                elif password != confirm:
                    st.error("Passwords do not match.")

                else:

                    salt, password_hash = hash_password(password)

                    users[username.strip()] = {
                        "password_salt": salt,
                        "password_hash": password_hash,
                        "role": "Admin"
                    }

                    save_users(users)

                    st.success(
                        "Administrator created. Please log in."
                    )

                    st.rerun()

        return

    if st.session_state.get("authenticated"):

        st.success(
            f"Logged in as {st.session_state['username']}"
        )

        st.write(
            "Role:",
            st.session_state["role"]
        )

        if st.button("Logout"):

            for key in ["authenticated", "username", "role"]:
                st.session_state.pop(key, None)

            st.rerun()

        return

    st.subheader("User Login")

    with st.form("login_form"):

        username = st.text_input("Username")

        password = st.text_input(
            "Password",
            type="password"
        )

        submitted = st.form_submit_button("Login")

        if submitted:

            user = users.get(username.strip())

            if user and verify_password(
                password,
                user["password_salt"],
                user["password_hash"]
            ):

                st.session_state["authenticated"] = True
                st.session_state["username"] = username.strip()
                st.session_state["role"] = user["role"]

                st.success("Login successful!")
                st.rerun()

            else:
                st.error("Invalid username or password.")


def is_admin():

    return (
        st.session_state.get("authenticated", False)
        and st.session_state.get("role") == "Admin"
    )


def is_authenticated():

    return st.session_state.get("authenticated", False)
def create_user(username, password, role):
    users = load_users()

    username = username.strip()

    if not username:
        return False, "Username is required."

    if len(password) < 12:
        return False, "Password must contain at least 12 characters."

    if username in users:
        return False, "Username already exists."

    if role not in ["Admin", "Analyst"]:
        return False, "Invalid role."

    salt, password_hash = hash_password(password)

    users[username] = {
        "password_salt": salt,
        "password_hash": password_hash,
        "role": role
    }

    save_users(users)

    return True, "User created successfully."
def show_user_management():

    if not is_admin():
        return

    st.divider()
    st.header("👥 User Management")

    st.subheader("Create New User")

    with st.form("create_user_form"):

        username = st.text_input("New Username")

        password = st.text_input(
            "New Password",
            type="password"
        )

        role = st.selectbox(
            "Select User Role",
            ["Analyst", "Admin"]
        )

        submitted = st.form_submit_button("Create User")

        if submitted:

            success, message = create_user(
                username,
                password,
                role
            )

            if success:
                st.success(message)
            else:
                st.error(message)

    st.subheader("Registered Users")

    users = load_users()

    for username, details in users.items():
        st.write(
            f"Username: {username} | Role: {details['role']}"
        )
