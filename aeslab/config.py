"""Параметри за замовчуванням. Усі значення можна змінити з CLI або в інтерактивній оболонці."""

# Ключі
PBKDF2_ITERATIONS = 600_000      # OWASP Password Storage Cheat Sheet для PBKDF2-HMAC-SHA256
SALT_BYTES = 16                  # NIST SP 800-132: щонайменше 128 біт
ALLOWED_KEY_BITS = (128, 192, 256)
DEFAULT_KEY_BITS = 256
MAC_KEY_BYTES = 32               # HMAC-SHA256

# Ліміт використань одного ключа даних. Для GCM з випадковими 96-бітними nonce
# NIST SP 800-38D обмежує кількість викликів 2^32; беремо значно менше значення,
# щоб ротація відбувалася задовго до межі.
MAX_USES_PER_KEY = 1_000_000
NONCE_REGISTRY_LIMIT = 10_000    # скільки відбитків nonce зберігати на ключ

# Режими
MODES = ("gcm", "cbc", "ctr")
DEFAULT_MODE = "gcm"
AES_BLOCK_BYTES = 16             # блок AES завжди 128 біт (FIPS 197), не налаштовується
GCM_NONCE_BYTES = 12             # рекомендована довжина nonce для GCM
GCM_ALLOWED_NONCE = (12, 16)
GCM_TAG_BYTES = 16
CBC_PADDINGS = ("pkcs7", "ansix923")
DEFAULT_PADDING = "pkcs7"

# Потокова обробка
CHUNK_SIZE = 1024 * 1024

# Формат контейнера
MAGIC = b"ALAB"
FORMAT_VERSION = 2

# Шляхи
KEYSTORE_PATH = "keystore.json"
LOG_PATH = "logs/aeslab.jsonl"
