import argparse
import hashlib
import secrets
import string
import os
import sys

try:
    import bcrypt
    BCRYPT_AVAILABLE = True
except ImportError:
    BCRYPT_AVAILABLE = False

def check_port(host, port, timeout=1):
    import socket
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except Exception:
        return False

def generate_password(length=16, complexity='high', passphrase=False):
    if passphrase:
        words = ["correct", "horse", "battery", "staple", "cyber", "security", "hack", "code"]
        return "-".join(secrets.choice(words) for _ in range(4))

    if complexity == 'low':
        chars = string.ascii_letters + string.digits
    elif complexity == 'medium':
        chars = string.ascii_letters + string.digits + string.punctuation
    else:
        chars = string.ascii_letters + string.digits + string.punctuation + string.ascii_uppercase + string.digits

    password = ''.join(secrets.choice(chars) for _ in range(length))
    return password

def create_hash(algo, text):
    algo = algo.lower()
    
    if algo == 'bcrypt':
        if not BCRYPT_AVAILABLE:
            return "Ошибка: библиотека bcrypt не установлена. Выполните: pip install bcrypt"
        salt = bcrypt.gensalt()
        return bcrypt.hashpw(text.encode('utf-8'), salt).decode('utf-8')
    
    if algo == 'ntlm':
        try:
            h = hashlib.new('md4')
            h.update(text.encode('utf-16le'))
            return h.hexdigest()
        except ValueError:
            return "Ошибка: алгоритм md4 не поддерживается вашей версией OpenSSL."

    if algo in hashlib.algorithms_available:
        h = hashlib.new(algo)
        h.update(text.encode('utf-8'))
        return h.hexdigest()
    
    return f"Ошибка: алгоритм {algo} не найден."

def detect_algo_by_length(hash_str):
    length = len(hash_str)
    if length == 32: return 'md5'
    if length == 40: return 'sha1'
    if length == 64: return 'sha256'
    if length == 128: return 'sha512'
    return None

def crack_hash(target_hash, wordlist_path, algo='auto'):
    if not os.path.exists(wordlist_path):
        return f"Ошибка: файл {wordlist_path} не найден."

    if algo == 'auto':
        algo = detect_algo_by_length(target_hash)
        if not algo:
            return "Ошибка: не удалось автоматически определить алгоритм. Укажите --algo вручную."

    print(f"[*] Начинаем перебор. Алгоритм: {algo}, Словарь: {wordlist_path}")
    
    with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            word = line.strip()
            if not word:
                continue
                
            current_hash = create_hash(algo, word)
            
            if current_hash == target_hash:
                return f"[+] Пароль найден: {word}"
                
    return "[-] Пароль не найден в данном словаре."

def main():
    parser = argparse.ArgumentParser(description="burmalSec - набор утилит для ИБ и КБ")
    subparsers = parser.add_subparsers(dest='command', help='Доступные команды')

    parser_pass = subparsers.add_parser('password', help='Генерация пароля')
    parser_pass.add_argument('--length', type=int, default=16, help='Длина пароля')
    parser_pass.add_argument('--complexity', choices=['low', 'medium', 'high'], default='high', help='Сложность пароля')
    parser_pass.add_argument('--passphrase', action='store_true', help='Сгенерировать парольную фразу')

    parser_hash = subparsers.add_parser('hash', help='Создание хеша')
    parser_hash.add_argument('--algo', required=True, help='Алгоритм (md5, sha256, bcrypt, ntlm и др.)')
    parser_hash.add_argument('--text', required=True, help='Текст для хеширования')

    parser_crack = subparsers.add_parser('crack', help='Дешифровка хеша по словарю')
    parser_crack.add_argument('--hash', required=True, help='Целевой хеш')
    parser_crack.add_argument('--wordlist', required=True, help='Путь к словарю')
    parser_crack.add_argument('--algo', default='auto', help='Алгоритм (по умолчанию авто-определение)')

    args = parser.parse_args()

    if args.command == 'password':
        pwd = generate_password(args.length, args.complexity, args.passphrase)
        print(f"Сгенерированный пароль: {pwd}")
        
    elif args.command == 'hash':
        h = create_hash(args.algo, args.text)
        print(f"Хеш ({args.algo}): {h}")
        
    elif args.command == 'crack':
        result = crack_hash(args.hash, args.wordlist, args.algo)
        print(result)
        
    else:
        parser.print_help()

if __name__ == '__main__':
    main()