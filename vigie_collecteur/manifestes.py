"""Les dépendances déclarées dans les fichiers de verrouillage.

Seules les versions exactes sont retenues : un verrou dit ce qui est installé,
une plage (« >=1.2 ») ne le dit pas. Chaque composant garde le fichier qui le
déclare. Deux exceptions, où une dépendance sans version connue garde une version
vide plutôt que de disparaître : Maven, qui n'a pas de verrou (`maven.py`), et
`requirements.txt`, qui en est un ou non selon la façon dont il est écrit.
"""
import json
import os
import re
import tomllib
from dataclasses import dataclass
from urllib.parse import quote


@dataclass(frozen=True, order=True)
class Composant:
    type: str      # type purl : npm, cargo, golang, pypi, composer, gem, maven, nuget
    espace: str
    nom: str
    version: str
    fichier: str
    exigence: str = ""   # ce que le fichier demande quand il ne fixe pas la version : « >=2.5,<49 »

    @property
    def purl(self):
        morceaux = [quote(m, safe="") for m in (self.espace.split("/") if self.espace else [])]
        morceaux.append(quote(self.nom, safe=""))
        version = f"@{quote(self.version, safe='+')}" if self.version else ""
        return f"pkg:{self.type}/{'/'.join(morceaux)}{version}"

    @property
    def nom_complet(self):
        return f"{self.espace}/{self.nom}" if self.espace else self.nom


def _npm(nom_complet):
    if nom_complet.startswith("@") and "/" in nom_complet:
        espace, nom = nom_complet.split("/", 1)
        return espace, nom
    return "", nom_complet


def package_lock(texte, fichier):
    donnees = json.loads(texte)
    vus = []
    paquets = donnees.get("packages")
    if isinstance(paquets, dict):  # lockfileVersion 2 et 3
        for chemin, infos in paquets.items():
            # Seuls les paquets installés comptent : pas la racine ni les espaces de travail locaux.
            if "node_modules/" not in chemin or not isinstance(infos, dict):
                continue
            nom = infos.get("name") or chemin.rsplit("node_modules/", 1)[-1]
            if infos.get("version"):
                vus.append(Composant("npm", *_npm(nom), str(infos["version"]), fichier))
        return vus

    def parcourir(dependances):  # lockfileVersion 1
        for nom, infos in (dependances or {}).items():
            if isinstance(infos, dict):
                if infos.get("version") and not str(infos["version"]).startswith(("file:", "git")):
                    vus.append(Composant("npm", *_npm(nom), str(infos["version"]), fichier))
                parcourir(infos.get("dependencies"))
    parcourir(donnees.get("dependencies"))
    return vus


# Un paquet du dépôt lui-même (espace de travail, chemin local) n'est pas une dépendance : son nom peut être
# celui d'un paquet public, et les failles de l'un ne sont pas celles de l'autre.
def cargo_lock(texte, fichier):
    return [Composant("cargo", "", p["name"], str(p["version"]), fichier)
            for p in tomllib.loads(texte).get("package", []) if p.get("name") and p.get("version") and p.get("source")]


def _local(source):
    """La source d'un paquet local : `{ editable = "." }` pour uv, `type = "directory"` pour Poetry."""
    return isinstance(source, dict) and (bool(source.keys() & {"editable", "virtual", "directory"})
                                         or source.get("type") in ("directory", "file"))


def poetry_ou_uv_lock(texte, fichier):
    return [Composant("pypi", "", p["name"], str(p["version"]), fichier)
            for p in tomllib.loads(texte).get("package", [])
            if p.get("name") and p.get("version") and not _local(p.get("source"))]


def pipfile_lock(texte, fichier):
    donnees = json.loads(texte)
    vus = []
    for section in ("default", "develop"):
        for nom, infos in (donnees.get(section) or {}).items():
            version = str((infos or {}).get("version") or "")
            if version.startswith("=="):
                vus.append(Composant("pypi", "", nom, version[2:], fichier))
    return vus


EXIGENCE = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)$")
VERSION_FIXEE = re.compile(r"^===?\s*([A-Za-z0-9.+!_-]+)$")
COMPARAISON = re.compile(r"^(?:===?|~=|!=|<=?|>=?)\s*[A-Za-z0-9.+!_*-]+$")
NOM_DANS_L_ADRESSE = re.compile(r"[#&]egg=([A-Za-z0-9._-]+)")


def _exigence_pip(ligne, fichier):
    """Une ligne de requirements.txt → son composant, ou None (option, chemin local, ligne illisible).
    L'adresse d'un paquet pris ailleurs n'est pas recopiée : elle peut porter un jeton d'accès."""
    ligne = re.sub(r"(?:^|\s)#.*", "", ligne)
    ligne = re.split(r"\s--?[a-z]", ligne, maxsplit=1)[0].strip()   # --hash=…, --config-settings=…
    if "://" in ligne.split("@", 1)[0]:   # « git+https://…#egg=nom », sans nom devant
        trouve = NOM_DANS_L_ADRESSE.search(ligne)
        return Composant("pypi", "", trouve[1], "", fichier) if trouve else None
    trouve = EXIGENCE.match(ligne)
    if not trouve:
        return None
    nom, reste = trouve[1], trouve[2]
    if nom.lower().endswith((".whl", ".zip", ".gz")):   # un paquet posé dans le dépôt
        return None
    if reste.startswith("@"):
        return Composant("pypi", "", nom, "", fichier)
    clauses = [c.strip() for c in reste.split(";", 1)[0].strip(" ()").split(",") if c.strip()]
    if not all(COMPARAISON.match(c) for c in clauses):
        return None
    fixees = [f[1] for c in clauses if (f := VERSION_FIXEE.match(c))]
    if fixees:
        return Composant("pypi", "", nom, fixees[0], fichier)
    return Composant("pypi", "", nom, "", fichier, ",".join(re.sub(r"\s+", "", c) for c in clauses))


def requirements(texte, fichier):
    """Une ligne qui ne fixe pas la version (« >=1.2 », « ==1.* », le nom seul) donne un composant
    sans version : le taire ferait passer l'inventaire pour complet."""
    lignes = re.sub(r"\\\r?\n", " ", texte).splitlines()
    return [c for ligne in lignes if (c := _exigence_pip(ligne, fichier))]


def _nom_pip(nom):
    return re.sub(r"[-_.]+", "-", nom).lower()


def sans_doublons_pip(composants):
    """Retire un paquet Python sans version quand un autre fichier du même dossier, ou d'un dossier parent,
    en fixe la version : `requirements.txt` à côté de `uv.lock` ou d'un `requirements` figé."""
    def dossier(c):
        return c.fichier.rpartition("/")[0]

    fixes = {}
    for c in composants:
        if c.type == "pypi" and c.version:
            fixes.setdefault(_nom_pip(c.nom), set()).add((dossier(c), c.fichier))

    def fixe_ailleurs(c):
        return any(fichier != c.fichier and (not d or f"{dossier(c)}/".startswith(f"{d}/"))
                   for d, fichier in fixes.get(_nom_pip(c.nom), ()))
    return {c for c in composants if c.type != "pypi" or c.version or not fixe_ailleurs(c)}


def go_mod(texte, fichier):
    vus, dans_bloc, go, chaine = [], False, "", ""
    for brute in texte.splitlines():
        ligne = brute.split("//", 1)[0].strip()
        if ligne.startswith("go "):
            go = ligne[3:].strip()
        elif ligne.startswith("toolchain go"):
            chaine = ligne[len("toolchain go"):].strip()
        elif ligne == "require (":
            dans_bloc = True
        elif dans_bloc and ligne == ")":
            dans_bloc = False
        elif dans_bloc or ligne.startswith("require "):
            morceaux = ligne.removeprefix("require ").split()
            if len(morceaux) == 2:
                espace, _, nom = morceaux[0].rpartition("/")
                vus.append(Composant("golang", espace, nom, morceaux[1], fichier))
    if chaine or go:  # la bibliothèque standard porte le chiffrement de Go
        vus.append(Composant("golang", "", "stdlib", chaine or go, fichier))
    return vus


def composer_lock(texte, fichier):
    donnees = json.loads(texte)
    vus = []
    for section in ("packages", "packages-dev"):
        for p in donnees.get(section) or []:
            if isinstance(p, dict) and "/" in str(p.get("name")) and p.get("version"):
                espace, nom = p["name"].split("/", 1)
                vus.append(Composant("composer", espace, nom, str(p["version"]).lstrip("v"), fichier))
    return vus


GEM = re.compile(r"^    ([A-Za-z0-9._-]+) \(([^)\s]+)\)$")


def gemfile_lock(texte, fichier):
    vus, dans_specs = [], False
    for ligne in texte.splitlines():
        if ligne.strip() == "specs:":
            dans_specs = True
            continue
        if ligne and not ligne.startswith(" "):
            dans_specs = False
        trouve = dans_specs and GEM.match(ligne)
        if trouve:
            vus.append(Composant("gem", "", trouve[1], trouve[2], fichier))
    return vus


def gradle_lockfile(texte, fichier):
    vus = []
    for ligne in texte.splitlines():
        coordonnees = ligne.split("=", 1)[0].strip()
        if coordonnees.count(":") == 2 and not coordonnees.startswith("#"):
            groupe, artefact, version = coordonnees.split(":")
            vus.append(Composant("maven", groupe, artefact, version, fichier))
    return vus


YARN_ENTETE = re.compile(r'^"?((?:@[^/"@]+/)?[^@"]+)@([^",]*)')
YARN_VERSION = re.compile(r'^  version:? "?([^"\s]+)"?$')
YARN_RESOLUTION = re.compile(r'^  resolution: "((?:@[^/"@]+/)?[^@"]+)@npm:([^"]+)"$')


def yarn_lock(texte, fichier):
    """Yarn 1 (« version "1.2.3" ») et Yarn 2 et suivants (« resolution: "nom@npm:1.2.3" »).
    Un paquet local, d'un dépôt git ou d'une adresse n'a pas de version publiée : il n'est pas retenu."""
    vus, nom = [], ""
    moderne = "\n__metadata:" in f"\n{texte}"
    for ligne in texte.splitlines():
        if moderne:
            trouve = YARN_RESOLUTION.match(ligne)
            if trouve:
                vus.append(Composant("npm", *_npm(trouve[1]), trouve[2].split("::", 1)[0], fichier))
        elif ligne and not ligne.startswith((" ", "#")):
            trouve = YARN_ENTETE.match(ligne)
            nom = trouve[1] if trouve else ""
            if trouve and trouve[2].startswith("npm:"):   # alias : « a@npm:b@^1 » installe b
                nom = trouve[2][4:].rsplit("@", 1)[0] if "@" in trouve[2][5:] else trouve[2][4:]
            elif trouve and re.match(r"(?:file|link|portal|git|git\+\w+|https?|github):", trouve[2]):
                nom = ""
        elif nom:
            trouve = YARN_VERSION.match(ligne)
            if trouve:
                vus.append(Composant("npm", *_npm(nom), trouve[1], fichier))
    return vus


PNPM_CLE = re.compile(r"""^  (['"]?)/?((?:@[^/@]+/)?[^/@'"]+)[@/](\d[^('"_:]*)(?:[(_][^'"]*)?\1:(?:\s*\{\})?$""")


def pnpm_lock(texte, fichier):
    """Les clés de la section « packages » : « nom@1.2.3 » (format 9), « /nom@1.2.3(pair) » (6), « /nom/1.2.3 » (5)."""
    vus, dans_packages = [], False
    for ligne in texte.splitlines():
        if ligne and not ligne.startswith(" "):
            dans_packages = ligne.startswith("packages:")
        trouve = dans_packages and PNPM_CLE.match(ligne)
        if trouve:
            vus.append(Composant("npm", *_npm(trouve[2]), trouve[3], fichier))
    return vus


def nuget_lock(texte, fichier):
    """packages.lock.json : par plateforme visée. Un projet de la même solution (« Project ») n'est pas un paquet."""
    vus = []
    for paquets in (json.loads(texte).get("dependencies") or {}).values():
        for nom, infos in paquets.items():
            if infos.get("type") != "Project" and infos.get("resolved"):
                vus.append(Composant("nuget", "", nom, str(infos["resolved"]), fichier))
    return vus


LECTEURS = {
    "package-lock.json": package_lock,
    "npm-shrinkwrap.json": package_lock,
    "Cargo.lock": cargo_lock,
    "poetry.lock": poetry_ou_uv_lock,
    "uv.lock": poetry_ou_uv_lock,
    "Pipfile.lock": pipfile_lock,
    "go.mod": go_mod,
    "composer.lock": composer_lock,
    "Gemfile.lock": gemfile_lock,
    "gradle.lockfile": gradle_lockfile,
    "yarn.lock": yarn_lock,
    "pnpm-lock.yaml": pnpm_lock,
    "packages.lock.json": nuget_lock,
}
REQUIREMENTS = re.compile(r"^requirements[\w.-]*\.txt$")


def lecteur(chemin):
    nom = os.path.basename(chemin)
    return LECTEURS.get(nom) or (requirements if REQUIREMENTS.match(nom) else None)


# Des fichiers de dépendances que le collecteur ne sait pas lire.
SANS_LECTEUR = frozenset({"bun.lock", "bun.lockb", "deno.lock", "pubspec.lock", "mix.lock", "Package.resolved",
                          "Podfile.lock", "packages.config", "conan.lock", "build.sbt"})
_NODE = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")
_GRADLE = (("gradle.lockfile",), re.compile(r"\b(?:implementation|api|compile|compileOnly|runtimeOnly)\b\s*[('\"]"))
_NET = (("packages.lock.json",), re.compile(r"<PackageReference\b"))
# Un manifeste → (les verrous qui le complètent, ce qui montre qu'il déclare des dépendances).
A_VERROUILLER = {
    "package.json": (_NODE, re.compile(r'"(?:dependencies|devDependencies)"\s*:\s*\{\s*"')),
    "Cargo.toml": (("Cargo.lock",), re.compile(r"^\[(?:.+\.)?dependencies", re.MULTILINE)),
    "composer.json": (("composer.lock",), re.compile(r'"require"\s*:\s*\{')),
    "Gemfile": (("Gemfile.lock",), re.compile(r"^\s*gem\s", re.MULTILINE)),
    "pyproject.toml": (("poetry.lock", "uv.lock"),
                       re.compile(r"^(?:dependencies\s*=\s*\[\s*[\"']|\[tool\.poetry\.dependencies\])", re.MULTILINE)),
    "build.gradle": _GRADLE, "build.gradle.kts": _GRADLE,
    ".csproj": _NET, ".fsproj": _NET, ".vbproj": _NET,
}


def _a_verrouiller(chemin):
    nom = os.path.basename(chemin)
    cle = nom if nom in A_VERROUILLER else os.path.splitext(nom)[1].lower()
    return (cle, *A_VERROUILLER[cle]) if cle in A_VERROUILLER else None


def non_lus(chemins, lire):
    """[(fichier, type)] : les dépendances que le dépôt déclare et que le collecteur ne lit pas.

    Un manifeste est couvert par un verrou du même dossier ou d'un dossier parent
    (espaces de travail). `lire(chemin)` donne le texte du fichier, ou None."""
    presents, sortie = set(chemins), []
    for chemin in chemins:
        nom = os.path.basename(chemin)
        if nom in SANS_LECTEUR:
            sortie.append((chemin, nom))
            continue
        regle = _a_verrouiller(chemin)
        if regle is None:
            continue
        cle, verrous, declare = regle
        dossiers = chemin.split("/")[:-1]
        parents = ["/".join([*dossiers[:n], ""]) if n else "" for n in range(len(dossiers) + 1)]
        if any(p + v in presents for p in parents for v in verrous):
            continue
        if declare.search(lire(chemin) or ""):
            sortie.append((chemin, cle))
    return sortie
