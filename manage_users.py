"""
CLI quản lý user — không cần sửa code, không cần SQL.

Cách dùng (chạy ở thư mục my_auth_server):

  python manage_users.py list
  python manage_users.py add <username> <password> [email]
  python manage_users.py passwd <username> <new_password>
  python manage_users.py disable <username>
  python manage_users.py enable <username>
  python manage_users.py delete <username>
  python manage_users.py extend <username> <số_ngày>     # gia hạn
  python manage_users.py reset_machine <username>        # bỏ ràng buộc máy

Lưu: users.json cùng thư mục.
"""
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone

import main as server  # tái dùng load_users / save_users / _hash_password


def cmd_list() -> int:
    users = server.load_users()
    if not users:
        print("(chưa có user nào)")
        return 0
    print(f"{'username':<20} {'tier':<20} {'active':<7} {'expires_at':<26} machine")
    print("-" * 90)
    for u in users.values():
        print(
            f"{u['username']:<20} "
            f"{u.get('tier', ''):<20} "
            f"{'YES' if u.get('is_active', True) else 'no':<7} "
            f"{u.get('expires_at', '')[:25]:<26} "
            f"{u.get('machine_id') or '-'}"
        )
    return 0


def cmd_add(username: str, password: str, email: str = "") -> int:
    users = server.load_users()
    if username in users:
        print(f"✗ User '{username}' đã tồn tại")
        return 1
    now = datetime.now(timezone.utc)
    users[username] = {
        "username": username,
        "password_hash": server._hash_password(password),
        "email": email,
        "tier": server.DEFAULT_TIER,
        "is_active": True,
        "created_at": now.isoformat(),
        "expires_at": (now + timedelta(days=3650)).isoformat(),
        "machine_id": None,
    }
    server.save_users(users)
    print(f"✓ Đã thêm user: {username}")
    return 0


def cmd_passwd(username: str, password: str) -> int:
    users = server.load_users()
    if username not in users:
        print(f"✗ User '{username}' không tồn tại")
        return 1
    users[username]["password_hash"] = server._hash_password(password)
    server.save_users(users)
    print(f"✓ Đã đổi mật khẩu user: {username}")
    return 0


def cmd_set_active(username: str, active: bool) -> int:
    users = server.load_users()
    if username not in users:
        print(f"✗ User '{username}' không tồn tại")
        return 1
    users[username]["is_active"] = active
    server.save_users(users)
    print(f"✓ {username}: is_active = {active}")
    return 0


def cmd_delete(username: str) -> int:
    users = server.load_users()
    if username not in users:
        print(f"✗ User '{username}' không tồn tại")
        return 1
    del users[username]
    server.save_users(users)
    print(f"✓ Đã xoá user: {username}")
    return 0


def cmd_extend(username: str, days: int) -> int:
    users = server.load_users()
    if username not in users:
        print(f"✗ User '{username}' không tồn tại")
        return 1
    base = datetime.now(timezone.utc)
    cur = users[username].get("expires_at")
    if cur:
        try:
            parsed = datetime.fromisoformat(cur)
            if parsed > base:
                base = parsed
        except ValueError:
            pass
    users[username]["expires_at"] = (base + timedelta(days=days)).isoformat()
    server.save_users(users)
    print(f"✓ Gia hạn {username} thêm {days} ngày → {users[username]['expires_at']}")
    return 0


def cmd_reset_machine(username: str) -> int:
    users = server.load_users()
    if username not in users:
        print(f"✗ User '{username}' không tồn tại")
        return 1
    users[username]["machine_id"] = None
    server.save_users(users)
    print(f"✓ Đã reset machine_id của {username}")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) < 1:
        print(__doc__)
        return 1
    cmd, *args = argv
    try:
        if cmd == "list":
            return cmd_list()
        if cmd == "add":
            return cmd_add(*args)
        if cmd == "passwd":
            return cmd_passwd(*args)
        if cmd == "disable":
            return cmd_set_active(args[0], False)
        if cmd == "enable":
            return cmd_set_active(args[0], True)
        if cmd == "delete":
            return cmd_delete(*args)
        if cmd == "extend":
            return cmd_extend(args[0], int(args[1]))
        if cmd == "reset_machine":
            return cmd_reset_machine(*args)
    except TypeError:
        print(f"✗ Sai số tham số cho lệnh '{cmd}'")
        print(__doc__)
        return 2
    print(f"✗ Lệnh không nhận diện: {cmd}")
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
