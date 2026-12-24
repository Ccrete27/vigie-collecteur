# Collecteur Vigie

Le collecteur dresse l'inventaire cryptographique d'un dépôt de code : les dépendances, les bibliothèques crypto importées, les algorithmes que le code nomme, les certificats présents et la configuration TLS livrée. Il produit un CBOM au format CycloneDX 1.6. L'éditeur relit ce fichier, puis le dépose dans son espace Vigie.

Il fonctionne chez l'éditeur, sur sa machine :

- il lit le dépôt sans rien modifier, et ne suit aucun lien symbolique ;
- il n'ouvre aucune connexion réseau (un test le vérifie, et l'image se lance avec `--network none`) ;
- il n'exécute rien de ce qu'il lit ;
- le CBOM ne contient aucune ligne de code, seulement des noms de fichiers et des numéros de ligne ;
- une clé privée trouvée dans le dépôt n'est pas lue : elle est signalée à l'écran, et n'entre pas dans le CBOM ;
- un magasin de clés (`.p12`, `.pfx`, `.jks`, `.jceks`, `.bks`, `.bcfks`, `.keystore`, `.truststore`) n'est pas ouvert : il est signalé à l'écran, et ses certificats manquent au CBOM. Pour les inventorier, exportez-les sans la clé dans un fichier `.pem`.

## Lancer le collecteur

Depuis le dossier du dépôt :

```
docker run --rm --network none --read-only -v "$PWD:/src:ro" ghcr.io/ccrete27/vigie-collecteur:0.6 /src --produit "Mon produit" --version-produit 2.4 > cbom.json
```

Le résumé s'affiche à l'écran, et le CBOM est écrit dans `cbom.json`. Relisez-le, puis déposez-le dans votre espace Vigie.

Sans Docker, avec Python 3.11 ou plus récent :

```
pip install git+https://github.com/Ccrete27/vigie-collecteur@v0.6.1
vigie-collecteur . --sortie cbom.json
```

## Vérifier l'image avant de la lancer

Chaque image publiée est signée avec cosign, sans clé (Sigstore), par le workflow `publier.yml` de ce dépôt :

```
cosign verify ghcr.io/ccrete27/vigie-collecteur:0.6 --certificate-identity-regexp '^https://github.com/Ccrete27/vigie-collecteur/.github/workflows/publier.yml@refs/tags/v' --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Ce qui est relevé

| Quoi | Comment |
|---|---|
| Dépendances | `package-lock.json`, `npm-shrinkwrap.json`, `Cargo.lock`, `go.mod` (et la bibliothèque standard de Go), `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `composer.lock`, `Gemfile.lock`, `gradle.lockfile`, `yarn.lock`, `pnpm-lock.yaml`, `packages.lock.json` (NuGet), `pom.xml` et `dependances-maven.txt` (Maven, voir plus bas) |
| Bibliothèques crypto importées | Les imports du code, pour les seules bibliothèques du catalogue ci-dessous : Python, JavaScript et TypeScript, Go, Rust, Java et Kotlin, C et C++ (`#include`), C#, VB.NET et F#, Swift, PHP, Ruby |
| Algorithmes | Recherche de motifs dans le code source et les fichiers de configuration : RSA, ECDSA, ECDH, Ed25519, X25519, Diffie-Hellman, DSA, courbes elliptiques sans usage précisé, X25519MLKEM768, X-Wing, ML-KEM, ML-DSA, SLH-DSA, MD5, SHA-1, DES et 3DES, RC4 |
| Certificats | Fichiers `.pem`, `.crt`, `.cer`, `.der` : algorithme et taille de la clé publique, algorithme de signature. Un fichier d'au moins 20 certificats (`ca-bundle.crt`) est tenu pour un magasin d'autorités : il est signalé, ses certificats ne sont pas listés |
| Configuration TLS livrée | nginx, Apache, `openssl.cnf`, `java.security` : versions de TLS, suites de chiffrement, groupes d'échange de clés (voir plus bas) |

Un `pom.xml` ne donne que les dépendances directes. Leur version est cherchée dans le fichier, puis dans ses parents présents dans le dépôt ; si un parent ou un BOM extérieur la fixe, la dépendance est relevée sans version. Rien n'est téléchargé.

Pour avoir aussi les dépendances indirectes, faites-les écrire par Maven à la racine du projet, avant de lancer le collecteur :

```
mvn dependency:tree -DoutputFile=dependances-maven.txt
```

Maven écrit un fichier `dependances-maven.txt` dans chaque module. Le collecteur le lit à la place des dépendances directes du module, avec les versions que Maven a retenues. Pour une analyse depuis GitHub ou GitLab, ces fichiers doivent être dans le dépôt. Une liste qui ne correspond plus à son `pom.xml` est signalée, et les dépendances directes restent relevées. Une liste incomplète ou d'un autre format n'est pas lue, et l'écran le dit.

Un `requirements.txt` ne fixe pas toujours les versions. Une ligne comme `cryptography>=2.5,<49`, ou un nom seul, est relevée sans version, avec ce qu'elle demande (`vigie:exigence`) : le collecteur ne devine pas ce qui est installé. Si un autre fichier du même dossier ou d'un dossier parent fixe la version (`uv.lock`, `poetry.lock`, un autre `requirements*.txt`), c'est elle qui est retenue. Pour donner les versions installées, et les dépendances indirectes, écrivez-les depuis l'environnement du produit, à côté du premier fichier :

```
pip freeze > requirements-installe.txt
```

Des dépendances que le collecteur ne sait pas lire sont signalées à l'écran et dans le CBOM : un format non lu (`bun.lock`, `Package.resolved`, `pubspec.lock`, `packages.config`…), ou un manifeste (`package.json`, `build.gradle`, `.csproj`…) sans fichier de verrouillage dans son dossier ou au-dessus.

RSA et ECDSA sont aussi reconnus sous leurs noms JOSE et COSE (`RS256`, `PS256`, `ES256`, `ES256K`…), ECDSA et ECDH sous ceux de .NET (`ECDsa`, `ECDiffieHellman`). Les fonctions de libsodium donnent leur algorithme : `crypto_sign` est Ed25519, `crypto_box`, `crypto_kx` et `crypto_scalarmult` sont X25519. Une clé ou une courbe elliptique nommée sans son usage (`KeyPairGenerator.getInstance("EC")`, `OPENSSL_KEYTYPE_EC`, `secp384r1`…) est relevée comme « Courbe elliptique (usage non précisé) » : elle peut servir à signer ou à échanger une clé.

Chaque occurrence d'algorithme porte son contexte (`additionalContext` de l'occurrence) :

| Contexte | Sens |
|---|---|
| `code` | Hors commentaire et hors chaîne de caractères, dans un fichier source. Ne prouve pas que ce code est exécuté. |
| `chaine` | Dans une chaîne de caractères (un nom passé à une API, un message, un import en Go…). |
| `commentaire` | Dans un commentaire. |
| `configuration` | Dans un fichier de configuration (`.conf`, `.cnf`, `.properties`), hors commentaire. |
| `test` | Dans un fichier de test (dossier `test`, `tests`, `spec`, `testdata`… ou nom comme `test_x.py`, `x_test.go`, `x.spec.ts`). |
| `certificat` | Dans un certificat lu par le collecteur. |
| `traduction` | Dans une chaîne d'un fichier de textes traduits (`l10n/fr.js`, `lang/pt_BR/auth.php`, `messages_fr.properties`) : un texte affiché, pas un usage. |
| `nom` | `sha1` ou `md5` qui nomme une donnée dans le code (`fichier.sha1`, `sha1: …`, `:sha1` en Ruby) : une colonne ou un champ, pas un calcul. |

L'analyse est lexicale, langage par langage : rien n'est compilé ni exécuté. Quand un même algorithme apparaît plusieurs fois sur une ligne, le contexte retenu est le plus fort (`code` et `configuration`, puis `chaine`, `nom`, `traduction`, `commentaire`). Au plus 50 emplacements sont gardés par algorithme et par contexte ; les totaux sont complets.

### Bibliothèques crypto importées

Une dépendance déclarée peut n'être jamais chargée, et une bibliothèque standard (module crypto de Node, Java JCA, bibliothèque standard de Go) n'est déclarée nulle part. L'import dit quelle bibliothèque le code charge. Seuls les modules du catalogue sont relevés : un module interne du dépôt n'entre jamais dans le CBOM. Un import dans un commentaire ou une chaîne ne compte pas ; dans un fichier de test, il a le contexte `test`.

| Langage | Bibliothèque | Modules relevés |
|---|---|---|
| Python | cryptography (Python) | `cryptography` |
| Python | PyNaCl (libsodium) | `nacl` |
| Python | PyCryptodome | `Crypto`, `Cryptodome` |
| Python | pyOpenSSL | `OpenSSL` |
| Python | ssl (bibliothèque standard de Python) | `ssl` |
| Python | liboqs-python (Open Quantum Safe) | `oqs` |
| JavaScript, TypeScript | Module crypto de Node.js | `crypto`, `node:crypto`, `tls`, `node:tls` |
| JavaScript, TypeScript | node-forge | `node-forge` |
| JavaScript, TypeScript | TweetNaCl.js | `tweetnacl` |
| JavaScript, TypeScript | libsodium.js | `libsodium-wrappers`, `libsodium-wrappers-sumo` |
| JavaScript, TypeScript | @noble/curves | `@noble/curves` |
| JavaScript, TypeScript | @noble/post-quantum | `@noble/post-quantum` |
| JavaScript, TypeScript | jose (JavaScript) | `jose` |
| JavaScript, TypeScript | crypto-js | `crypto-js` |
| Go | Bibliothèque standard de Go (crypto) | `crypto/`, `crypto` |
| Go | golang.org/x/crypto | `golang.org/x/crypto` |
| Go | CIRCL (Cloudflare) | `github.com/cloudflare/circl` |
| Rust | ring | `ring` |
| Rust | rustls | `rustls` |
| Rust | openssl (Rust) | `openssl` |
| Rust | aws-lc-rs | `aws_lc_rs` |
| Rust | sodiumoxide (libsodium) | `sodiumoxide` |
| Rust | oqs (Open Quantum Safe, Rust) | `oqs` |
| Rust | rsa (RustCrypto) | `rsa` |
| Rust | dsa (RustCrypto) | `dsa` |
| Rust | ecdsa (RustCrypto) | `ecdsa` |
| Rust | p256 (RustCrypto) | `p256` |
| Rust | p384 (RustCrypto) | `p384` |
| Rust | p521 (RustCrypto) | `p521` |
| Rust | k256 (RustCrypto) | `k256` |
| Rust | ml-kem (RustCrypto) | `ml_kem` |
| Rust | ml-dsa (RustCrypto) | `ml_dsa` |
| Rust | slh-dsa (RustCrypto) | `slh_dsa` |
| Rust | libcrux-ml-kem | `libcrux_ml_kem` |
| Rust | libcrux-ml-dsa | `libcrux_ml_dsa` |
| Rust | ed25519-dalek | `ed25519_dalek` |
| Rust | x25519-dalek | `x25519_dalek` |
| Rust | curve25519-dalek | `curve25519_dalek` |
| Rust | boring (BoringSSL, Rust) | `boring` |
| Rust | native-tls | `native_tls` |
| Rust | jsonwebtoken (Rust) | `jsonwebtoken` |
| Rust | josekit | `josekit` |
| Rust | snow (protocole Noise) | `snow` |
| Rust | hpke (Rust) | `hpke` |
| C#, VB.NET, F# | Cryptographie de .NET (bibliothèque standard) | `System.Security.Cryptography`, `System.Net.Security` |
| C#, VB.NET, F# | Microsoft IdentityModel (jetons JWT) | `Microsoft.IdentityModel.Tokens`, `Microsoft.IdentityModel.JsonWebTokens`, `System.IdentityModel.Tokens.Jwt` |
| C#, VB.NET, F# | Bouncy Castle (.NET) | `Org.BouncyCastle` |
| C#, VB.NET, F# | NSec (libsodium) | `NSec.Cryptography` |
| C#, VB.NET, F# | Sodium.Core (libsodium) | `Sodium` |
| C#, VB.NET, F# | jose-jwt (.NET) | `Jose` |
| Swift | OpenSSL (ou une bibliothèque compatible : BoringSSL, LibreSSL) | `OpenSSL` |
| Swift | Cryptographie d'Apple (CryptoKit, CommonCrypto, Security) | `CryptoKit`, `CommonCrypto`, `Security` |
| Swift | Swift Crypto | `Crypto`, `CryptoExtras`, `_CryptoExtras` |
| Swift | Swift Certificates (X.509) | `X509` |
| Swift | SwiftNIO SSL (BoringSSL) | `NIOSSL` |
| Swift | CryptoSwift | `CryptoSwift` |
| Swift | Swift-Sodium (libsodium) | `Sodium`, `Clibsodium` |
| Swift | JWTKit | `JWTKit` |
| Java, Kotlin, Scala, Groovy | Java JCA et JSSE (bibliothèque standard) | `javax.crypto`, `java.security`, `javax.net.ssl` |
| Java, Kotlin, Scala, Groovy | Bouncy Castle | `org.bouncycastle` |
| C, C++, Objective-C | OpenSSL (ou une bibliothèque compatible : BoringSSL, LibreSSL) | `openssl/` |
| C, C++, Objective-C | libsodium | `sodium.h`, `sodium/` |
| C, C++, Objective-C | Mbed TLS | `mbedtls/`, `psa/crypto.h` |
| C, C++, Objective-C | Botan | `botan/` |
| C, C++, Objective-C | wolfSSL | `wolfssl/` |
| C, C++, Objective-C | GnuTLS | `gnutls/` |
| C, C++, Objective-C | liboqs (Open Quantum Safe) | `oqs/` |
| PHP | phpseclib | `phpseclib3`, `phpseclib` |
| PHP | Halite (Paragon IE) | `ParagonIE\Halite` |
| PHP | defuse/php-encryption | `Defuse\Crypto` |
| PHP | firebase/php-jwt | `Firebase\JWT` |
| PHP | lcobucci/jwt | `Lcobucci\JWT` |
| PHP | JWT Framework (web-token) | `Jose\Component` |
| PHP | Extension openssl de PHP | sans import : appel de `openssl_*(` |
| PHP | Extension sodium de PHP (libsodium) | sans import : appel de `sodium_crypto_*(` |
| Ruby | openssl (Ruby) | `openssl`, ou sans import `OpenSSL::` |
| Ruby | RbNaCl (libsodium) | `rbnacl`, ou sans import `RbNaCl::` |
| Ruby | jwt (Ruby) | `jwt`, ou sans import `JWT.encode`, `JWT.decode` |

Chaque bibliothèque importée devient un composant `library` dont le `bom-ref` commence par `import/`, sans version (la version se lit dans les dépendances déclarées), avec un `purl` quand la bibliothèque a un paquet. Chaque import est une occurrence : fichier, ligne, contexte (`code` ou `test`). Un module est couvert quand il est le module du catalogue ou un de ses sous-modules (`nacl` couvre `nacl.public`, pas `naclx`) ; un chemin qui finit par `/` couvre tout ce qui est en dessous.

PHP, Ruby et Rust se servent d'une bibliothèque sans l'importer : une extension de PHP, une constante que Rails a déjà chargée, un chemin complet de Rust (`rsa::pkcs8::`). La première ligne du fichier qui la nomme tient alors lieu d'import, une seule par fichier. En Rust, un nom que le fichier donne à autre chose (`mod hpke;`, `use openssl::rsa;`) ne compte pas.

Un import ne dit pas quel algorithme la bibliothèque sert, ni que le code qui l'importe est appelé.

### Algorithmes rattachés à leur bibliothèque

Un import lie des noms : `from cryptography.hazmat.primitives.asymmetric import rsa` lie `rsa`, `import "crypto/mlkem"` lie `mlkem`, `import java.security.KeyPairGenerator;` lie `KeyPairGenerator`. Quand un algorithme est nommé sur une ligne qui appelle l'un de ces noms (le nom suivi de `.`, `::`, `\` ou `(`, hors chaîne et hors commentaire), il est rattaché à la bibliothèque : `rsa.generate_private_key(`, `mlkem.GenerateKey768(`, `KeyPairGenerator.getInstance("RSA")`.

Dans le CBOM, la bibliothèque importée fournit l'algorithme : `dependencies` porte `{"ref": "import/<clé>", "provides": ["crypto/algorithme/<algorithme>"]}`, et l'algorithme porte `vigie:appels:<clé>`, le nombre de lignes.

Les noms liés : Python (`import`, `from … import`, avec `as`), Go (chemin ou alias), JavaScript et TypeScript (`require`, `import` par défaut, `* as`, `{ … }`), Rust (`use`, listes `{ … }`, `as`, et la racine du paquet), Java (une classe importée, pas `.*`), PHP (`use`, `as`), Ruby (`OpenSSL`, `RbNaCl`, `JWT`), C#, VB.NET et F# (les types d'algorithmes de `System.Security.Cryptography` : `RSA`, `ECDsa`, `MLKem`…), Swift (ceux de CryptoKit et de Swift Crypto : `P256`, `Curve25519`, `MLKEM768`…). Une bibliothèque nommée sans import (`openssl_pkey_new(`, `OpenSSL::`, `rsa::`) est rattachée de la même façon. En C et C++, un `#include` ne lie aucun nom : rien n'est rattaché. Une ligne d'import n'est pas un appel ; un algorithme seulement nommé dans un commentaire n'est pas rattaché.

### Configuration TLS livrée

Les fichiers lus : extensions `.conf`, `.cnf` et `.security`, `nginx.conf`, `httpd.conf`, `ssl.conf`, `openssl.cnf`, `java.security`, et les fichiers sans extension des dossiers `sites-available`, `sites-enabled`, `conf.d`, `nginx`, `apache2`, `httpd`.

| Source | Directives lues |
|---|---|
| nginx | `ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve`, `ssl_conf_command` (`MinProtocol`, `MaxProtocol`, `CipherString`, `Ciphersuites`, `Groups`, `Curves`) |
| Apache | `SSLProtocol`, `SSLCipherSuite`, `SSLOpenSSLConfCmd` (mêmes commandes) |
| OpenSSL | `MinProtocol`, `MaxProtocol`, `CipherString`, `Ciphersuites`, `Groups`, `Curves` |
| Java | `jdk.tls.disabledAlgorithms`, `jdk.tls.namedGroups` |

Chaque source d'un fichier donne un bien `cryptographic-asset` de type `protocol` (`protocolProperties.type` = `tls`) : ses suites dans `cipherSuites`, et dans `cryptoRefArray` les algorithmes du document que nomment ses groupes (X25519MLKEM768, X25519…). Chaque directive lue est une occurrence, avec sa ligne et le contexte `configuration`. Plusieurs blocs `server` d'un même fichier sont réunis.

Rien n'est déduit des valeurs par défaut d'un logiciel. Une version est dite activée si le fichier l'écrit, ou la place au-dessus de `MinProtocol` (et sous `MaxProtocol`) ; refusée si le fichier la retire ou la place hors de ces bornes. `SSLProtocol all` est noté tel quel (`vigie:tls:toutes-versions`) : toutes les versions que la bibliothèque connaît, sauf celles retirées. Quand une seule version est activée, elle va aussi dans `protocolProperties.version` (`1.3`).

### Propriétés propres à Vigie

Ce qui n'a pas de place dans CycloneDX passe par des propriétés `vigie:*`. Elles font partie du format du collecteur : une propriété ne change pas de sens sans changement de version mineure.

| Propriété | Valeur |
|---|---|
| `vigie:famille` | `vulnerable` (cassable par l'algorithme de Shor), `post-quantique` (FIPS 203, 204, 205), `hybride`, `faible` (déjà déconseillé), `inconnue` |
| `vigie:occurrences` | Nombre total de lignes et de certificats où l'algorithme apparaît |
| `vigie:occurrences:<contexte>` | Le même nombre, pour un contexte du tableau ci-dessus |
| `vigie:preuve` | Sur une bibliothèque : `import` quand elle vient d'un import du code, ou d'un usage sans import (absente sur une dépendance déclarée) |
| `vigie:imports` | Sur une bibliothèque importée : nombre total de lignes qui l'importent |
| `vigie:imports:<contexte>` | Le même nombre, pour le contexte `code` ou `test` |
| `vigie:appels:<clé>` | Sur un algorithme : nombre de lignes qui l'appellent à travers la bibliothèque importée `<clé>` |
| `vigie:preuve` | Sur une configuration TLS : `configuration` |
| `vigie:tls:source` | `nginx`, `apache`, `openssl` ou `java` |
| `vigie:tls:versions` | Versions activées par le fichier, sous leur nom OpenSSL, séparées par des virgules : `SSLv2`, `SSLv3`, `TLSv1`, `TLSv1.1`, `TLSv1.2`, `TLSv1.3` |
| `vigie:tls:versions-refusees` | Versions que le fichier retire, même notation |
| `vigie:tls:toutes-versions` | `oui` quand Apache écrit `SSLProtocol all` |
| `vigie:tls:groupes` | Groupes d'échange de clés, tels qu'écrits (`X25519MLKEM768`, `prime256v1`…) |
| `vigie:tls:exclus` | Suites ou algorithmes retirés (`!RC4`, `jdk.tls.disabledAlgorithms`…), sans leur signe |
| `vigie:exigence` | Sur une dépendance Python sans version : ce que `requirements.txt` demande (`>=2.5,<49`). Une propriété par exigence différente |
| `vigie:certificats-d-autorites` | Sur le document : nombre de certificats laissés de côté parce qu'ils viennent d'un magasin d'autorités |
| `vigie:dependances-non-lues:<type>` | Sur le document (`metadata.properties`) : nombre de fichiers de dépendances de ce type que le collecteur n'a pas pu lire |

Sur un algorithme : `vigie:famille`, `vigie:occurrences`, `vigie:occurrences:<contexte>` et `vigie:appels:<clé>`. Sur une bibliothèque importée : `vigie:preuve`, `vigie:imports` et `vigie:imports:<contexte>`. Sur une configuration TLS : `vigie:preuve` et les `vigie:tls:*` qui ont une valeur. Toutes les valeurs sont des chaînes, comme le veut CycloneDX.

Les dossiers `node_modules`, `vendor`, `.venv`, `target`, `dist` et `build` sont sautés : les dépendances se lisent dans les fichiers de verrouillage. Un paquet du dépôt lui-même (espace de travail, chemin local) n'est pas compté comme une dépendance. Un fichier de plus de 2 Mo n'est pas lu.

## Limites

La recherche d'algorithmes repose sur des motifs. Le contexte sépare les mentions dans les commentaires, les chaînes et les tests, mais une occurrence dans le code ne prouve pas que ce code est appelé. Le collecteur ne voit pas un algorithme choisi par une bibliothèque sans être nommé dans le code, et il ne rattache un algorithme à sa bibliothèque que sur la ligne même de l'appel (voir plus haut) : un appel indirect, à travers une variable, une fonction ou un autre fichier, n'est pas suivi. C'est pourquoi le CBOM est relu par l'éditeur, puis par Vigie, avant toute conclusion.

Ne sont pas encore lus : les dépendances indirectes d'un `pom.xml` sans la liste de Maven, les dépendances d'un projet Swift (`Package.resolved`), une bibliothèque Rust renommée dans `Cargo.toml`, les binaires.

## Développer

```
python -m unittest discover -s tests -t .
```

Les tests n'ont besoin de rien d'autre que Python. Le test de conformité au schéma CycloneDX 1.6 demande `cyclonedx-python-lib[json-validation]` ; la CI le rend obligatoire.

## Licence

Apache 2.0 : voir `LICENSE` et `NOTICE`.
