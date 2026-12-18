"""Les dépendances déclarées dans les fichiers de verrouillage.

Seules les versions exactes sont retenues : un verrou dit ce qui est installé,
une plage (« >=1.2 ») ne le dit pas. Chaque composant garde le fichier qui le
déclare.
"""
import json
import os
import re
import tomllib
from dataclasses import dataclass
from urllib.parse import quote


@dataclass(frozen=True, order=True)
class Composant:
    type: str      # type purl : npm, cargo, golang, pypi, composer, gem, maven
    espace: str
    nom: str
    version: str
    fichier: str

    @property
    def purl(self):
        morceaux = [quote(m, safe="") for m in (self.espace.split("/") if self.espace else [])]
        morceaux.append(quote(self.nom, safe=""))
        return f"pkg:{self.type}/{'/'.join(morceaux)}@{quote(self.version, safe='+')}"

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


def cargo_lock(texte, fichier):
    return [Composant("cargo", "", p["name"], str(p["version"]), fichier)
            for p in tomllib.loads(texte).get("package", []) if p.get("name") and p.get("version")]


def poetry_ou_uv_lock(texte, fichier):
    return [Composant("pypi", "", p["name"], str(p["version"]), fichier)
            for p in tomllib.loads(texte).get("package", []) if p.get("name") and p.get("version")]


def pipfile_lock(texte, fichier):
    donnees = json.loads(texte)
    vus = []
    for section in ("default", "develop"):
        for nom, infos in (donnees.get(section) or {}).items():
            version = str((infos or {}).get("version") or "")
            if version.startswith("=="):
                vus.append(Composant("pypi", "", nom, version[2:], fichier))
    return vus


EXIGENCE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.+!_-]+)\s*(?:[;#].*)?$")


def requirements(texte, fichier):
    vus = []
    for ligne in texte.splitlines():
        trouve = EXIGENCE.match(ligne.split(" \\", 1)[0])
        if trouve:
            vus.append(Composant("pypi", "", trouve[1], trouve[2], fichier))
    return vus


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
}
REQUIREMENTS = re.compile(r"^requirements[\w.-]*\.txt$")


def lecteur(chemin):
    nom = os.path.basename(chemin)
    return LECTEURS.get(nom) or (requirements if REQUIREMENTS.match(nom) else None)
