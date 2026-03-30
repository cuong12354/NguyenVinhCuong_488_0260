import rsa, os

KEY_DIR = 'cipher/rsa/keys'

if not os.path.exists(KEY_DIR):
    os.makedirs(KEY_DIR)

class RSACipher:
    def __init__(self):
        pass

    def generate_keys(self):
        (public_key, private_key) = rsa.newkeys(1024)

        with open(f'{KEY_DIR}/publicKey.pem', 'wb') as p:
            p.write(public_key.save_pkcs1('PEM'))

        with open(f'{KEY_DIR}/privateKey.pem', 'wb') as p:
            p.write(private_key.save_pkcs1('PEM'))

    def load_keys(self):
        try:
            with open(f'{KEY_DIR}/publicKey.pem', 'rb') as p:
                public_key = rsa.PublicKey.load_pkcs1(p.read())

            with open(f'{KEY_DIR}/privateKey.pem', 'rb') as p:
                private_key = rsa.PrivateKey.load_pkcs1(p.read())

            return private_key, public_key

        except:
            raise Exception("Chưa tạo key! Hãy gọi /generate_keys trước")

    def encrypt(self, message, key):
        return rsa.encrypt(message.encode('utf-8'), key)

    def decrypt(self, ciphertext, key):
        try:
            return rsa.decrypt(ciphertext, key).decode('utf-8')
        except Exception as e:
            return f"Lỗi giải mã: {str(e)}"

    def sign(self, message, key):
        return rsa.sign(message.encode('utf-8'), key, 'SHA-256')

    def verify(self, message, signature, key):
        try:
            rsa.verify(message.encode('utf-8'), signature, key)
            return True
        except:
            return False