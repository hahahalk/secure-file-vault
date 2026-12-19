from pathlib import Path
import tempfile
import argparse
import getpass
import os
import sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.exceptions import InvalidTag
MAGIC = B'SVLT'
VERSION = 1
version_bytes = VERSION.to_bytes(1, 'big')


#обработка парсера
parser = argparse.ArgumentParser(
	description='Secure file vault - шифрование, расшифрование файлов'
)
parser.add_argument('mode',
	choices=['encrypt','decrypt',],
	help='выбери мод, encrypt - шифрование, decrypt - расшифрование'
)
parser.add_argument(
	'filename', 
	help='выбери файл который тебе надо шифровать/расшифровать'
)
args = parser.parse_args()


#пароли
password = getpass.getpass('введите пароль: ').encode('utf-8')
data = b'Hello secure vault!'


class InvalidVaultError(Exception):
	pass

class UnsupportedVersionError(Exception):
	pass

class TruncatedVaultError(Exception):
	pass

#kdf
def derive_key(password, salt):
	kdf = Argon2id(
		salt=salt,
		length=32,
		iterations=3,
		lanes=4,
		memory_cost=65536
	)
	key = kdf.derive(password)
	return key

#шифрование
def encrypt_file(data, password):
	salt = os.urandom(16)
	key = derive_key(password, salt)
	nonce = os.urandom(12)
	aes = AESGCM(key)
	encrypted = aes.encrypt(nonce, data, None)

	#формирование контейнера
	vault_data = MAGIC + version_bytes + salt + nonce + encrypted

	return vault_data

#расшифровка
def decrypt_file(vault_data, password):
	if len(vault_data) < 49:
		raise TruncatedVaultError('Некорректный файл')

	if vault_data[:4] != MAGIC:
		raise InvalidVaultError('это не контейнер vault')
	

	version_bytes = vault_data[4:5]
	version = int.from_bytes(version_bytes, 'big')
	if version != VERSION:
		raise UnsupportedVersionError('версия не равняется 1')
	

	salt = vault_data[5:21]
	nonce = vault_data[21:33]
	encrypted = vault_data[33:]

	key = derive_key(password, salt)
	aes = AESGCM(key)

	decrypted = aes.decrypt(nonce, encrypted, None)

	return decrypted

#атомарная запись
def safe_write(output_path, data):
	temp_path = None
	
	try:
		with tempfile.NamedTemporaryFile(delete=False, dir=output_path.parent) as file:
			file.write(data)
			temp_path = Path(file.name)

		os.link(temp_path, output_path)

	finally:
		if temp_path is not None and temp_path.exists():
			temp_path.unlink()





#обработка команд encrypt
if args.mode == 'encrypt':
	try:
		output_filename = args.filename + '.vault'
	
		print('режим шифровки')
		with open(args.filename, 'rb') as file:
			data = file.read()
			print('args\nmode: ', args.mode,'\nfilename: ', args.filename, '\n')
		vault_data = encrypt_file(data, password)
	
		safe_write(Path(output_filename), vault_data)

	except FileExistsError:
		print("файл уже существует, перезапись отклонена")
	except FileNotFoundError:
		print('файл не найден')
	except PermissionError:
		print('недостаточно прав для работы с файлом')
	except OSError:
		print('ошибка файловой системы')


#обработка команд decrypt
elif args.mode == 'decrypt':
	if args.filename.endswith('.vault'):
		try:
			output_filename = args.filename.removesuffix('.vault')
			print('режим расшифровки')
			with open(args.filename, 'rb') as file:
				vault_data = file.read()	
				print('args\nmode: ', args.mode,'\nfilename: ', args.filename, '\n')
		
			restored = decrypt_file(vault_data, password)
			
			safe_write(Path(output_filename), restored)
		except FileNotFoundError:
			print('файл не найден')
		except FileExistsError:
			print('файл уже существует, перезапись отклонена')
		except InvalidTag:
			print('файл поврежден или неверный пароль')
		except TruncatedVaultError:
			print("слишком короткий контейнер")
		except PermissionError:
			print('недостаточно прав для работы с файлом')	
		except OSError:
			print('ошибка файловой системы')
		except UnsupportedVersionError:
			print('замечена неподдерживаемая версия контейнера')
		except InvalidVaultError:
			print('это не контейнер vault')

	else:
		print('этот режим поддерживает только .vault')
		sys.exit()

