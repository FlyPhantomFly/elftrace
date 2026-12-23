# RSA signatures by unusual keys

`<bits>.spki` is a public key; `.pkcs1`, `.pss` (SHA-256) and `.pss512`
(SHA-512) are its signatures over `ELFTrace signature check`, without a line
end. The private keys were not kept. To make new ones:

    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:16384 -out key.pem
    openssl pkey -in key.pem -pubout -outform DER -out 16384.spki
    openssl dgst -sha256 -sign key.pem -out 16384.pkcs1 msg
    openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 -sign key.pem -out 16384.pss msg
