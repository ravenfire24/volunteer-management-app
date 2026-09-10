from flask import request, current_app
from flask_restful import Resource, reqparse
from flask_jwt_extended import (
    create_access_token, create_refresh_token,
    get_jwt_identity, jwt_required
)
from passlib.hash import sha256_crypt
from . import db  
from datetime import datetime, timedelta
import pytz
import smtplib,ssl
from email.message import EmailMessage
import secrets
import os

register_parser = reqparse.RequestParser()
register_parser.add_argument('email', type=str, required=True, help="Email cannot be blank!")
register_parser.add_argument('password', type=str, required=True, help="Password cannot be blank!")
register_parser.add_argument('role', type=str, choices=('admin', 'volunteer'), default='volunteer')

login_parser = reqparse.RequestParser()
login_parser.add_argument('email', type=str, required=True, help="Email cannot be blank!")
login_parser.add_argument('password', type=str, required=True, help="Password cannot be blank!")
login_parser.add_argument('role', type=str, choices=('admin', 'volunteer'), required=False)

email_parser = reqparse.RequestParser()
email_parser.add_argument('email', type=str, required=True, help="Email cannot be blank!")


class Register(Resource):
    def post(self):
        args = register_parser.parse_args()
        email = args['email'].lower()
        raw_password = args['password']
        role = args['role']

        min_password_length = current_app.config.get('MIN_PASSWORD_LENGTH', 8)
        if len(raw_password) < min_password_length:
            return {"message": f"Password must be at least {min_password_length} characters long."}, 400

        if role == 'admin' and not current_app.config.get('ALLOW_PUBLIC_ADMIN_REGISTRATION'):
            return {"message": "Admin accounts cannot be created through public registration."}, 403

        password = sha256_crypt.hash(raw_password)
        
        central = pytz.timezone('US/Central')
        central_time = datetime.now(central)

        conn = db.get_db()
        cursor = conn.cursor()

        try:
            cursor.execute("SELECT * FROM usercredentials WHERE email = %s", (email,))
            if cursor.fetchone():
                # Check if account has been verified
                cursor.execute("SELECT verified FROM verification_codes WHERE email = %s", (email,))
                result = cursor.fetchone()

                if result and result["verified"] == 1: # boolean stored as 1/0 in MySQL
                    return {"message": "User with this email already exists and is verified."}, 400
                else:
                    return {"message": "User with this email already exists, but is not verified."}, 400
            else:
                cursor.execute(
                    "INSERT INTO usercredentials (email, password_hash, role, created_at) VALUES (%s, %s, %s, %s)",
                    (email, password, role, central_time)
                )
                conn.commit()
            return {"message": "Registration successful!"}, 201
        except Exception as e:
            conn.rollback()
            return {"error": str(e)}, 500
        finally:
            cursor.close()
            conn.close()


class Login(Resource):
    def post(self):
        args = login_parser.parse_args()
        email = args['email'].lower()
        password = args['password']
        requested_role = args.get('role')

        conn = db.get_db()
        cursor = conn.cursor()

        try:
            cursor.execute(
                "SELECT user_id, email, password_hash, role FROM usercredentials WHERE email = %s",
                (email,)
            )

            user = cursor.fetchone()
            if user:
                # Check if account has been verified
                cursor.execute("SELECT verified FROM verification_codes WHERE email = %s", (email,))
                result = cursor.fetchone()

                if result and result["verified"] == 1:

                    if user and sha256_crypt.verify(password, user['password_hash']) and (not requested_role or user['role'] == requested_role):
                        user_info = {
                            "user_id": user["user_id"],
                            "email": user["email"],
                            "role": user["role"]
                        }
                        access_token = create_access_token(identity=user["email"])
                        refresh_token = create_refresh_token(identity=user["email"])
                        return {
                            "message": "Login successful",
                            "tokens": {
                                "access_token": access_token,
                                "refresh_token": refresh_token
                            },
                            "user": user_info
                        }, 200
                    else:
                        return {"message": "Invalid login information"}, 401
                else:
                    return{"message" : "Account not verified. Please proceed to the registration page to verify your account."},401
            else:
                return {"message": "Account does not exist"}, 401
        except Exception as e:
            return {"error": str(e)}, 500
        finally:
            cursor.close()
            conn.close()



class RefreshToken(Resource):

    @jwt_required(refresh=True)
    def post(self):
        identity = get_jwt_identity()

        new_access_token = create_access_token(identity=identity)
        return {"message": "New token created", "access_token": new_access_token}, 200


class DeleteAccount(Resource):
    @jwt_required()
    def delete(self):
        
        email = get_jwt_identity()

        conn = db.get_db()
        cursor = conn.cursor()

        try:
            
            cursor.execute("SELECT user_id FROM usercredentials WHERE email = %s", (email,))
            user = cursor.fetchone()
            if not user:
                return {"message": "User not found."}, 404
            
            user_id = user['user_id']

           
            cursor.execute("DELETE FROM userprofile WHERE volunteer_id = %s", (user_id,))

            # Delete user credentials
            cursor.execute("DELETE FROM usercredentials WHERE user_id = %s", (user_id,))

            
            conn.commit()
            return {"message": f"Account and profile for {email} deleted successfully."}, 200
        
        except Exception as e:
            
            conn.rollback()
            return {"error": str(e)}, 500
        
        finally:
           
            cursor.close()
            conn.close()


class EmailVerification(Resource):

    def post(self):
        args = email_parser.parse_args()
        user_email = args['email'].lower()

        conn = db.get_db()
        cursor = conn.cursor()

        # Check if email is already registered
        try:
            cursor.execute("SELECT verified FROM verification_codes WHERE email = %s", (user_email,))
            existing_code = cursor.fetchone()
            if existing_code and existing_code.get("verified") == 1:
                return {'message': 'A code has already been issued. Please refer to your previous email'}, 200
               
        except Exception as e:
            conn.rollback()
            return {"error": str(e)}, 500

        code = secrets.randbelow(900000) + 100000
        expires_at = datetime.utcnow() + timedelta(minutes=15)

        # Store in database email -> code
        try:
            if existing_code:
                cursor.execute(
                    """
                    UPDATE verification_codes
                    SET code = %s, verified = 0, expires_at = %s, attempt_count = 0
                    WHERE email = %s
                    """,
                    (code, expires_at, user_email)
                )
            else:
                cursor.execute(
                    "INSERT INTO verification_codes (email, code, expires_at, attempt_count) VALUES (%s, %s, %s, %s)",
                    (user_email, code, expires_at, 0)
                )
            conn.commit()

            # Create email message
            msg = EmailMessage()
            msg['Subject'] = 'Email Verification'
            msg['To'] = user_email
            msg.set_content(f"Your verification code is {code}")

            # Setup config for server connection
            port = 465
            smtp_server = "smtp.gmail.com"
            sender_email = os.getenv("EMAIL_SENDER", "volunteerscheduleplatform@gmail.com")
            sender_password = os.getenv("email_password") or os.getenv("EMAIL_PASSWORD")

            if not sender_password and not current_app.config.get('ALLOW_MISSING_EMAIL_PASSWORD'):
                return {'message': 'Email password is not configured.'}, 500
            if sender_password:
                sender_password = sender_password.replace(" ", "")

            msg['From'] = sender_email

            # Create connection and send message
            context = ssl.create_default_context()
            try:
                with smtplib.SMTP_SSL(smtp_server, port, context=context) as server:
                    server.login(sender_email, sender_password)
                    server.send_message(msg)
                return {'message': 'Verification code sent successfully'}, 200
            except Exception:
                return {'message': 'Unable to send verification email'}, 500

        except Exception as e:
            conn.rollback()
            return {"error": str(e)}, 500
        finally:
            cursor.close()
            conn.close()




class EmailCodeConfirmation(Resource):
    def post(self):
        data = request.get_json() or {}
        email = data.get("email", "").lower()
        code = data.get("code")

        if not email or code is None:
            return {'message': 'Email and code are required'}, 400

        # Setup connection and cursor
        conn = db.get_db()
        cursor = conn.cursor()

        # Select code from database
        try:
            cursor.execute("SELECT code, expires_at, attempt_count FROM verification_codes WHERE email=%s", (email,))
            result = cursor.fetchone()

            if not result:
                return {'message': 'Invalid code'}, 400

            attempt_count = result.get("attempt_count") or 0
            if attempt_count >= 5:
                return {'message': 'Too many verification attempts. Request a new code.'}, 429

            expires_at = result.get("expires_at")
            if expires_at:
                if isinstance(expires_at, str):
                    expires_at = datetime.fromisoformat(expires_at.replace("Z", "+00:00")).replace(tzinfo=None)
                if datetime.utcnow() > expires_at:
                    return {'message': 'Verification code has expired'}, 400

            if str(result["code"]) == str(code):
                try:
                    cursor.execute(
                        "UPDATE verification_codes SET verified = 1, attempt_count = 0 WHERE email = %s",
                        (email,)
                    )
                    conn.commit()
                    return {'message': 'Verified'}, 200
                except Exception as e:
                    conn.rollback()
                    return {"error": str(e)}, 500
                
            else:
                cursor.execute(
                    "UPDATE verification_codes SET attempt_count = attempt_count + 1 WHERE email = %s",
                    (email,)
                )
                conn.commit()
                return {'message': 'Invalid code'}, 400
            
        except Exception as e:
            conn.rollback()
            return {"error": str(e)}, 500
        finally:
            cursor.close()
            conn.close()
            
