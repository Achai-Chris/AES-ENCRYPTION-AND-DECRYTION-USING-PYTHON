import tkinter as tk
from tkinter import messagebox
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import base64
import hashlib
import secrets

undo_history = []
key_visible = False


def get_text(widget):
    return widget.get("1.0", tk.END).strip()


def set_text(widget, value):
    widget.delete("1.0", tk.END)
    widget.insert("1.0", value)


def save_state():
    state = {
        "message": get_text(message_entry),
        "key": key_entry.get(),
        "encrypted": get_text(encrypted_entry),
        "decrypted": get_text(decrypted_entry)
    }
    undo_history.append(state)

    if len(undo_history) > 30:
        undo_history.pop(0)


def undo_action():
    if not undo_history:
        messagebox.showinfo("Undo", "There is no previous action to undo.")
        return

    state = undo_history.pop()

    set_text(message_entry, state["message"])
    key_entry.delete(0, tk.END)
    key_entry.insert(0, state["key"])
    set_text(encrypted_entry, state["encrypted"])
    set_text(decrypted_entry, state["decrypted"])

    messagebox.showinfo("Undo", "Previous information restored successfully.")


def generate_key():
    save_state()
    key = secrets.token_urlsafe(24)

    key_entry.delete(0, tk.END)
    key_entry.insert(0, key)

    messagebox.showinfo("Success", "A new secret key has been generated.")


def toggle_key_visibility():
    global key_visible

    key_visible = not key_visible

    if key_visible:
        key_entry.config(show="")
        visibility_button.config(text="Hide")
    else:
        key_entry.config(show="*")
        visibility_button.config(text="Show")


def copy_key():
    key = key_entry.get()

    if not key:
        messagebox.showwarning("Warning", "There is no secret key to copy.")
        return

    root.clipboard_clear()
    root.clipboard_append(key)
    root.update()

    messagebox.showinfo("Success", "Secret key copied to clipboard.")


def derive_key(secret_key, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        secret_key.encode("utf-8"),
        salt,
        200000,
        dklen=32
    )


def encrypt_message():
    message = get_text(message_entry)
    secret_key = key_entry.get().strip()

    if not message or not secret_key:
        messagebox.showwarning(
            "Missing Information",
            "Please enter a message and secret key."
        )
        return

    try:
        salt = get_random_bytes(16)
        key = derive_key(secret_key, salt)
        nonce = get_random_bytes(12)

        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(
            message.encode("utf-8")
        )

        encrypted_data = salt + nonce + tag + ciphertext
        encrypted_text = base64.b64encode(encrypted_data).decode("utf-8")

        save_state()
        set_text(encrypted_entry, encrypted_text)
        set_text(decrypted_entry, "")

        messagebox.showinfo(
            "Success",
            "Message encrypted successfully."
        )

    except Exception as error:
        messagebox.showerror("Encryption Error", str(error))


def decrypt_message():
    encrypted_text = get_text(encrypted_entry)
    secret_key = key_entry.get().strip()

    if not encrypted_text or not secret_key:
        messagebox.showwarning(
            "Missing Information",
            "Please enter the encrypted message and secret key."
        )
        return

    try:
        encrypted_data = base64.b64decode(
            encrypted_text,
            validate=True
        )

        if len(encrypted_data) < 44:
            raise ValueError("Invalid encrypted message.")

        salt = encrypted_data[:16]
        nonce = encrypted_data[16:28]
        tag = encrypted_data[28:44]
        ciphertext = encrypted_data[44:]

        key = derive_key(secret_key, salt)

        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        decrypted_data = cipher.decrypt_and_verify(ciphertext, tag)

        decrypted_text = decrypted_data.decode("utf-8")

        save_state()
        set_text(decrypted_entry, decrypted_text)

        messagebox.showinfo(
            "Success",
            "Message decrypted successfully."
        )

    except Exception:
        messagebox.showerror(
            "Decryption Error",
            "Decryption failed. Check your secret key and encrypted message."
        )


def clear_fields():
    if not any([
        get_text(message_entry),
        key_entry.get(),
        get_text(encrypted_entry),
        get_text(decrypted_entry)
    ]):
        messagebox.showinfo("Clear", "The fields are already empty.")
        return

    save_state()

    set_text(message_entry, "")
    key_entry.delete(0, tk.END)
    set_text(encrypted_entry, "")
    set_text(decrypted_entry, "")

    messagebox.showinfo("Success", "All fields have been cleared.")


root = tk.Tk()
root.title("AES Encryption and Decryption")
root.geometry("760x680")
root.resizable(False, False)
root.configure(bg="#f4f4f4")

root.update_idletasks()
screen_width = root.winfo_screenwidth()
screen_height = root.winfo_screenheight()
x_position = (screen_width - 760) // 2
y_position = (screen_height - 680) // 2
root.geometry(f"760x680+{x_position}+{y_position}")

title = tk.Label(
    root,
    text="AES ENCRYPTION AND DECRYPTION",
    font=("Segoe UI", 19, "bold"),
    bg="#f4f4f4",
    fg="#263b63"
)
title.pack(pady=22)

main_frame = tk.Frame(root, bg="#f4f4f4")
main_frame.pack(fill="both", expand=True, padx=28)

message_label = tk.Label(
    main_frame,
    text="Enter Plaintext Message:",
    font=("Segoe UI", 11, "bold"),
    bg="#f4f4f4"
)
message_label.pack(anchor="w")

message_entry = tk.Text(
    main_frame,
    height=4,
    font=("Segoe UI", 11),
    wrap="word",
    relief="solid",
    bd=1
)
message_entry.pack(fill="x", pady=(6, 16))

key_label = tk.Label(
    main_frame,
    text="Enter or Generate Secret Key:",
    font=("Segoe UI", 11, "bold"),
    bg="#f4f4f4"
)
key_label.pack(anchor="w")

key_frame = tk.Frame(main_frame, bg="#f4f4f4")
key_frame.pack(fill="x", pady=(6, 20))

key_entry = tk.Entry(
    key_frame,
    font=("Segoe UI", 11),
    show="*",
    relief="solid",
    bd=1
)
key_entry.pack(side="left", fill="x", expand=True, ipady=8)

visibility_button = tk.Button(
    key_frame,
    text="Show",
    command=toggle_key_visibility,
    font=("Segoe UI", 9),
    width=7
)
visibility_button.pack(side="left", padx=5)

generate_button = tk.Button(
    key_frame,
    text="Generate Key",
    command=generate_key,
    font=("Segoe UI", 9, "bold"),
    bg="#2878bd",
    fg="white",
    width=13
)
generate_button.pack(side="left", padx=3)

copy_button = tk.Button(
    key_frame,
    text="Copy Key",
    command=copy_key,
    font=("Segoe UI", 9, "bold"),
    bg="#555555",
    fg="white",
    width=10
)
copy_button.pack(side="left", padx=3)

button_frame = tk.Frame(main_frame, bg="#f4f4f4")
button_frame.pack(pady=(0, 18))

encrypt_button = tk.Button(
    button_frame,
    text="Encrypt Message",
    command=encrypt_message,
    font=("Segoe UI", 10, "bold"),
    bg="#2878bd",
    fg="white",
    width=17,
    pady=8
)
encrypt_button.pack(side="left", padx=5)

decrypt_button = tk.Button(
    button_frame,
    text="Decrypt Message",
    command=decrypt_message,
    font=("Segoe UI", 10, "bold"),
    bg="#41965b",
    fg="white",
    width=17,
    pady=8
)
decrypt_button.pack(side="left", padx=5)

undo_button = tk.Button(
    button_frame,
    text="Undo",
    command=undo_action,
    font=("Segoe UI", 10, "bold"),
    bg="#e69b25",
    fg="white",
    width=9,
    pady=8
)
undo_button.pack(side="left", padx=5)

clear_button = tk.Button(
    button_frame,
    text="Clear",
    command=clear_fields,
    font=("Segoe UI", 10, "bold"),
    bg="#555555",
    fg="white",
    width=9,
    pady=8
)
clear_button.pack(side="left", padx=5)

encrypted_label = tk.Label(
    main_frame,
    text="Encrypted Message (Ciphertext):",
    font=("Segoe UI", 11, "bold"),
    bg="#f4f4f4"
)
encrypted_label.pack(anchor="w")

encrypted_entry = tk.Text(
    main_frame,
    height=4,
    font=("Segoe UI", 10),
    wrap="word",
    relief="solid",
    bd=1
)
encrypted_entry.pack(fill="x", pady=(6, 16))

decrypted_label = tk.Label(
    main_frame,
    text="Decrypted Message:",
    font=("Segoe UI", 11, "bold"),
    bg="#f4f4f4"
)
decrypted_label.pack(anchor="w")

decrypted_entry = tk.Text(
    main_frame,
    height=3,
    font=("Segoe UI", 10),
    wrap="word",
    relief="solid",
    bd=1
)
decrypted_entry.pack(fill="x", pady=(6, 12))

root.mainloop()