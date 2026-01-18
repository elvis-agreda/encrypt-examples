import hashlib
import base64
#install pycryptodome
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

def get_derived_key(key: str) -> bytes:
    """
    Deriva una clave binaria de 16 bytes a partir de una cadena de texto.

    Calcula el hash SHA-256 de la llave proporcionada y utiliza la primera 
    mitad de la representación hexadecimal para generar un bytearray.

    Args:
        key (str): La clave secreta o passphrase.

    Returns:
        bytes: Una clave de 16 bytes lista para ser usada en el cifrador.
    """
    # Convertir la llave secreta en un hash SHA256
    hasher = hashlib.sha256()
    hasher.update(key.encode('utf-8'))
    
    key_string = hasher.hexdigest()
    
    # Obtener los primeros 16 bytes representados en hex (32 caracteres)
    # Nota: 16 bytes generan una clave para AES-128. 
    # Para AES-256 real se necesitarían 32 bytes.
    first_half = key_string[:len(key_string) // 2]
    
    # Convertir de hex a bytes (equivalente a Buffer.from(..., 'hex'))
    key_bytes = bytes.fromhex(first_half)
    
    return key_bytes

def encrypt_aes256(message: str, key: str) -> str:
    """
    Cifra un mensaje de texto plano utilizando AES en modo ECB.

    El proceso incluye:
    1. Derivación de la clave.
    2. Aplicación de padding PKCS7 al mensaje (bloques de 16 bytes).
    3. Cifrado AES.
    4. Codificación del resultado en Base64.

    Args:
        message (str): El mensaje de texto que se desea cifrar.
        key (str): La contraseña utilizada para generar la clave de cifrado.

    Returns:
        str: El mensaje cifrado (ciphertext) codificado en Base64.
    """
    key_bytes = get_derived_key(key)
    
    cipher = AES.new(key_bytes, AES.MODE_ECB)
    
    # Node.js aplica padding PKCS7 automáticamente. En Python debemos hacerlo manual.
    message_bytes = message.encode('utf-8')
    padded_message = pad(message_bytes, AES.block_size) # AES.block_size es 16
    
    ciphertext_bytes = cipher.encrypt(padded_message)
    
    # Retornar en Base64
    return base64.b64encode(ciphertext_bytes).decode('utf-8')

def decrypt_aes256(ciphertext_b64: str, key: str) -> str:
    """
    Descifra un mensaje en Base64 cifrado previamente con AES (ECB).

    Args:
        ciphertext_b64 (str): El mensaje cifrado en formato Base64.
        key (str): La misma contraseña utilizada para el cifrado.

    Returns:
        str: El mensaje original descifrado en texto plano, o un mensaje
             de error si el padding o la clave son incorrectos.
    """
    key_bytes = get_derived_key(key)
    
    cipher = AES.new(key_bytes, AES.MODE_ECB)
    
    # Decodificar base64 a bytes
    try:
        encrypted_bytes = base64.b64decode(ciphertext_b64)
    except Exception:
        return "Error: Base64 inválido"
    
    # Desencriptar
    decrypted_padded = cipher.decrypt(encrypted_bytes)
    
    # Quitar el padding
    try:
        decrypted_message = unpad(decrypted_padded, AES.block_size)
        return decrypted_message.decode('utf-8')
    except ValueError:
        return "Error: Padding incorrecto o clave errónea"