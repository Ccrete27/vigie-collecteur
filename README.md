# Collecteur Vigie

Le collecteur dresse l'inventaire cryptographique d'un dépôt de code : les dépendances, les algorithmes que le code nomme et les certificats présents. Il produit un CBOM au format CycloneDX 1.6. L'éditeur relit ce fichier, puis le dépose dans son espace Vigie.

Il fonctionne chez l'éditeur, sur sa machine :

- il lit le dépôt sans rien modifier, et ne suit aucun lien symbolique ;
- il n'ouvre aucune connexion réseau (un test le vérifie, et l'image se lance avec `--network none`) ;
- il n'exécute rien de ce qu'il lit ;
- le CBOM ne contient aucune ligne de code, seulement des noms de fichiers et des numéros de ligne ;
- une clé privée trouvée dans le dépôt n'est pas lue : elle est signalée à l'écran, et n'entre pas dans le CBOM.

## Lancer le collecteur

Depuis le dossier du dépôt :

```
docker run --rm --network none --read-only -v "$PWD:/src:ro" ghcr.io/ccrete27/vigie-collecteur:0.1 /src --produit "Mon produit" --version-produit 2.4 > cbom.json
```

Le résumé s'affiche à l'écran, et le CBOM est écrit dans `cbom.json`. Relisez-le, puis déposez-le dans votre espace Vigie.

Sans Docker, avec Python 3.11 ou plus récent :

```
pip install git+https://github.com/Ccrete27/vigie-collecteur@v0.1.0
vigie-collecteur . --sortie cbom.json
```

## Vérifier l'image avant de la lancer

Chaque image publiée est signée avec cosign, sans clé (Sigstore), par le workflow `publier.yml` de ce dépôt :

```
cosign verify ghcr.io/ccrete27/vigie-collecteur:0.1 --certificate-identity-regexp '^https://github.com/Ccrete27/vigie-collecteur/.github/workflows/publier.yml@refs/tags/v' --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Ce qui est relevé

| Quoi | Comment |
|---|---|
| Dépendances | `package-lock.json`, `npm-shrinkwrap.json`, `Cargo.lock`, `go.mod` (et la bibliothèque standard de Go), `requirements*.txt` (versions exactes), `poetry.lock`, `uv.lock`, `Pipfile.lock`, `composer.lock`, `Gemfile.lock`, `gradle.lockfile` |
| Algorithmes | Recherche de motifs dans le code source et les fichiers de configuration : RSA, ECDSA, ECDH, Ed25519, X25519, Diffie-Hellman, DSA, X25519MLKEM768, ML-KEM, ML-DSA, SLH-DSA, MD5, SHA-1, DES et 3DES, RC4 |
| Certificats | Fichiers `.pem`, `.crt`, `.cer`, `.der` : algorithme et taille de la clé publique, algorithme de signature |

Les dossiers `node_modules`, `vendor`, `.venv`, `target`, `dist` et `build` sont sautés : les dépendances se lisent dans les fichiers de verrouillage. Un fichier de plus de 2 Mo n'est pas lu.

## Limites

La recherche d'algorithmes repose sur des motifs. Elle trouve aussi les mentions dans les commentaires et les tests, et elle ne voit pas un algorithme choisi par une bibliothèque sans être nommé dans le code. C'est pourquoi le CBOM est relu par l'éditeur, puis par Vigie, avant toute conclusion.

Ne sont pas encore lus : `yarn.lock`, `pnpm-lock.yaml`, `pom.xml` sans fichier de verrouillage Gradle, les binaires.

## Développer

```
python -m unittest discover -s tests -t .
```

Les tests n'ont besoin de rien d'autre que Python. Le test de conformité au schéma CycloneDX 1.6 demande `cyclonedx-python-lib[json-validation]` ; la CI le rend obligatoire.

## Licence

Apache 2.0 : voir `LICENSE` et `NOTICE`.
