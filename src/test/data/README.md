# Test Data

:warning: **DISCLAIMER The entire key material stored in this directory is exclusively intended FOR TESTING PURPOSES and
should NOT be therefore used for any other purposes.**

This README explains how keys for testing the toolbox can be created.
Required are the CLI tools `openssl` and `keytool`.

## Key Generation with OpenSSL

Here is a short procedure on how to store a Ed25519 private key into the Java KeyStore (JKS) of type PKCS12, suitable
for testing purposes.

```shell
# Create a ED25519 private key
openssl genpkey -algorithm ed25519 -out private.pem
#openssl pkey -in private.pem -pubout -out public.pem
#openssl pkey -inform pem -in private.pem -outform der -out private.der
#cat private.pem | openssl pkey -pubout -outform der -out public.der

# Generate cert request for CA
openssl req -x509 -sha256 -new -key private.pem -out myserver.csr

# Generate self signed expiry-time 10 years
openssl x509 -sha256 -days 3652 -in myserver.csr -signkey private.pem -out myselfsigned.crt

# Create PKCS12 keystore from private key and public certificate
openssl pkcs12 -export -name myalias -in myselfsigned.crt -inkey private.pem -out mykeystore.p12

# Convert PKCS12 keystore into a JKS keystore
# CAUTION Different store and key passwords not supported for PKCS12 KeyStores
keytool -importkeystore \
    -deststorepass changeit \
    -destkeypass   changeit \
    -destkeystore  mykeystore.jks \
    -srckeystore   mykeystore.p12 \
    -srcstoretype  PKCS12 \
    -srcstorepass  changeit \
    -alias         myalias
```

By merely repeating the procedure described above, you may keep adding further (PKCS12 keystore) entries into the JKS
store.

## Key Generation in Keystore

The following commands can generate new key pairs in the keystore itself:

```shell
# P-256
keytool -genkeypair -alias p256 \
  -keyalg EC -keysize 256 -sigalg SHA256withECDSA \
  -validity 3652 -storetype JKS \
  -keystore mykeystore.jks -storepass changeit
# Ed25519
keytool -genkeypair -alias ed25519 \
  -keyalg Ed25519 -keysize 255 -sigalg Ed25519 \
  -validity 3652 -storetype JKS \
  -keystore mykeystore.jks -storepass changeit
```

The public keys can also be extracted to use for example as verification method in a DID log:
```shell
# P-256 key
keytool -exportcert -alias p256 -keystore mykeystore.jks -rfc -file p256.tmp -storepass changeit
openssl x509 -pubkey -noout -in p256.tmp > p256.pem

# Ed25519 key
keytool -exportcert -alias ed25519 -keystore mykeystore.jks -rfc -file ed25519.tmp -storepass changeit
openssl x509 -pubkey -noout -in ed25519.tmp > ed25519.pem
```

## List Keys in Keystore

To list all entries available in the JKS (use -v for verbose output), simply rely on the `keytool -list` command, e.g.:

```shell
keytool -list -storepass changeit -keystore mykeystore.jks
```

It should produce the following output:

```
Keystore type: PKCS12
Keystore provider: SUN

Your keystore contains 5 entries

ed25519, Dec 9, 2026, PrivateKeyEntry, 
Certificate fingerprint (SHA-256): AB:1A:DD:44:94:05:2C:DC:F9:44:90:DB:C4:62:51:86:7C:0E:AA:4A:04:30:D7:38:6A:6C:19:A6:05:DA:8F:1E
myalias, Dec 9, 2024, PrivateKeyEntry, 
Certificate fingerprint (SHA-256): B9:8F:73:F8:EF:C8:E9:B1:7B:63:DF:A6:5C:B5:52:75:FB:B5:05:FF:B6:B2:57:3F:85:03:9A:75:32:90:28:ED
myalias2, Mar 21, 2025, PrivateKeyEntry, 
Certificate fingerprint (SHA-256): 2C:14:57:A0:BB:37:44:97:F9:3C:E6:33:4C:F5:0F:E9:AC:AB:86:01:CC:CE:59:BD:4D:62:42:3E:A9:40:6C:40
myalias3, Mar 21, 2025, PrivateKeyEntry, 
Certificate fingerprint (SHA-256): EB:82:96:8D:B3:68:C5:AE:D9:59:39:46:16:30:3B:CC:7C:06:48:D6:45:BA:72:01:38:12:61:45:B1:93:F6:00
p256, Dec 9, 2026, PrivateKeyEntry, 
Certificate fingerprint (SHA-256): F8:7F:0B:AD:9E:4E:0B:C6:58:45:9B:DD:D3:56:41:09:30:3C:80:B7:75:2E:EA:BA:82:DC:E8:C6:84:34:1E:AA
```
