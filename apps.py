

from flask import Flask, request, jsonify
import jwt, uuid
from datetime import datetime, timedelta
from functools import wraps


#-------access and refresh token method-------#

app = Flask(__name__)
app.config['SECRET_KEY'] = 'MYKEY'
revoke_token= set()

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        
        auth_header = request.headers.get('Authorization')
        
        if not auth_header:
            return jsonify({"message":"Authorization header missing"}), 401
        
        part= auth_header.split()
        if len(part) != 2 or part[0]!= 'Bearer':
            return jsonify({"message":"invalid authorization header"}), 401
         
        access_token= part[1]
        
        if not access_token:
            return jsonify({"message": "token is missing"}), 401

        try:
            payload= jwt.decode(
                access_token,
                app.config['SECRET_KEY'],
                algorithms=['HS256']
            )
            
            if payload.get('jti') in revoke_token:
                return jsonify({"message":"Token has been revoked"}), 401
                

            if payload.get("type") != "access":
                return jsonify({"message": "access token required"}), 401

        except jwt.ExpiredSignatureError:
            return jsonify({"message": "token has expired"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"message": "invalid token"}), 401

        return f(*args, **kwargs)

    return decorated


def create_token(name, token_type, expire_time):
    payload= jwt.encode({
        "name": name,
        "type": token_type,
        "jti": str(uuid.uuid4()),
        "exp": datetime.utcnow() + expire_time
    },
        app.config['SECRET_KEY'],
        algorithm= 'HS256'  
    )
    return payload


@app.route('/login', methods=['POST'])
def login():
    data= request.json
    name= data.get('name')
    
    if name== 'joshua' and data.get('password')== '1234':
    
        access_token= create_token(
            name,
            'access',
            timedelta(minutes=15)        
        )
        
        refresh_token= create_token(
            name,
            'refresh',
            timedelta(days=7)
        
        )
        return jsonify({
            
                "access_token": access_token,
                "refresh_token": refresh_token
            })


@app.route('/refresh', methods=['POST'])
def refresh():
    
    auth_header = request.headers.get('Authorization')
    
    if not auth_header:
        return jsonify({"message":"Authorization header missing"}), 401
   
    try:
        part= auth_header.split()
        
        if len(part) != 2 or part[0]!= 'Bearer':
            return jsonify({"message":"Invalid authorization header"}), 401
         
        refresh_token= part[1]
        
        payload = jwt.decode(
            refresh_token,
            app.config['SECRET_KEY'],
            algorithms=['HS256']
        )
        
        if payload.get('jti') in revoke_token:
                return jsonify({"message":"Token has been revoked"}), 401
                


        if payload['type'] != 'refresh':
            return jsonify({"message": "refresh token required"}), 401

        new_access_token = create_token(
            payload['name'],
            'access',
            timedelta(minutes=15)
        )

        return jsonify({
            "access_token": new_access_token
        })

    except jwt.ExpiredSignatureError:
        return jsonify({"message": "refresh token expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "invalid refresh token"}), 401


@app.route('/logout/revoke', methods=['POST'])
def revoke():
    auth_header = request.headers.get('Authorization')
    
    if not auth_header:
        return jsonify({"message":"Authorization header missing"}), 401
   
    try:
        part= auth_header.split()
        
        if len(part) != 2 or part[0]!= 'Bearer':
            return jsonify({"message":"Invalid authorization header"}), 401
         
        refresh_token= part[1]
        
        payload = jwt.decode(
            refresh_token,
            app.config['SECRET_KEY'],
            algorithms=['HS256']
        )
        
        if payload['type']!= 'refresh':
            return jsonify({"message":"Invalid token type"}), 401
        
        jti= payload['jti']
        revoke_token.add(jti)
        
        
        return jsonify({"message":"Token revoked successfully"}), 200
        
    except jwt.InvalidTokenError:
        return jsonify({"message":"Invalid token"}), 401
    except jwt.ExpiredSignatureError:
        return jsonify({"message":"Token has expired"}), 401

    
    
@app.route('/message',methods=['GET'])
@token_required
def message():
    return jsonify({"message": "you have access"})




if __name__ == '__main__':
    app.run(debug=True)
    
    
    
    
    
   