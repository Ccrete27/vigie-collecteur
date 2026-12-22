"""Les dépendances d'un projet Maven, lues dans les `pom.xml` du dépôt.

Maven n'a pas de fichier de verrouillage : un pom.xml ne donne que les
dépendances directes, et souvent leur version ailleurs. Elle est cherchée, comme
le fait Maven, dans le fichier, puis dans ses parents présents dans le dépôt
(`<properties>`, `<dependencyManagement>`). Rien n'est téléchargé : une version
fixée par un parent ou un BOM extérieur au dépôt reste vide, jamais
inventée.
"""
import posixpath
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from .manifestes import Composant

NOM = "pom.xml"
PROPRIETE = re.compile(r"\$\{([^${}]+)\}")
PROFONDEUR_MAX = 20


@dataclass
class Pom:
    fichier: str
    groupe: str = ""
    artefact: str = ""
    version: str = ""
    parent: tuple = ()          # (groupe, artefact, version) du parent déclaré
    chemin_parent: str = ""     # relativePath, « ../pom.xml » par défaut
    proprietes: dict = field(default_factory=dict)
    gerees: dict = field(default_factory=dict)       # (groupe, artefact) → version, telle qu'écrite
    dependances: list = field(default_factory=list)  # [(groupe, artefact, version)], telles qu'écrites


def _nom(element):
    return element.tag.rsplit("}", 1)[-1] if isinstance(element.tag, str) else ""


def _enfant(element, nom):
    return next((e for e in element if _nom(e) == nom), None) if element is not None else None


def _texte(element, nom):
    trouve = _enfant(element, nom)
    return (trouve.text or "").strip() if trouve is not None else ""


def _enfants(element, nom):
    """Les enfants de l'élément `nom`, ou rien s'il est absent."""
    trouve = _enfant(element, nom)
    return list(trouve) if trouve is not None else []


def _dependances(element):
    return [(_texte(d, "groupId"), _texte(d, "artifactId"), _texte(d, "version"))
            for d in _enfants(element, "dependencies") if _nom(d) == "dependency"]


def lire(texte, fichier):
    """Lève ValueError si le fichier n'est pas un pom.xml lisible. Une déclaration
    DOCTYPE est refusée : un pom n'en a pas besoin, et ses entités peuvent se
    déplier sans fin."""
    if "<!DOCTYPE" in texte or "<!ENTITY" in texte:
        raise ValueError("DOCTYPE refusé")
    try:
        racine = ET.fromstring(texte.lstrip("\ufeff").strip())
    except ET.ParseError as erreur:
        raise ValueError("XML illisible") from erreur
    if _nom(racine) != "project":
        raise ValueError("pas un projet Maven")
    parent = _enfant(racine, "parent")
    pom = Pom(fichier, _texte(racine, "groupId"), _texte(racine, "artifactId"), _texte(racine, "version"))
    if parent is not None:
        pom.parent = (_texte(parent, "groupId"), _texte(parent, "artifactId"), _texte(parent, "version"))
        relatif = _enfant(parent, "relativePath")
        pom.chemin_parent = "../pom.xml" if relatif is None else (relatif.text or "").strip()
    for p in _enfants(racine, "properties"):
        pom.proprietes[_nom(p)] = (p.text or "").strip()
    pom.gerees = {(g, a): v for g, a, v in _dependances(_enfant(racine, "dependencyManagement")) if v}
    pom.dependances = _dependances(racine)
    return pom


def _lignee(pom, par_fichier):
    """Le pom, puis ses parents présents dans le dépôt, du plus proche au plus lointain."""
    lignee = [pom]
    while len(lignee) < PROFONDEUR_MAX and lignee[-1].parent and lignee[-1].chemin_parent:
        actuel = lignee[-1]
        chemin = posixpath.normpath(posixpath.join(posixpath.dirname(actuel.fichier), actuel.chemin_parent))
        suivant = par_fichier.get(chemin) or par_fichier.get(posixpath.join(chemin, NOM))
        # Le fichier trouvé doit être le parent déclaré : Maven l'ignore sinon.
        if suivant is None or suivant.artefact != actuel.parent[1]:
            break
        lignee.append(suivant)
    return lignee


def _resoudre(valeur, proprietes):
    for _ in range(PROFONDEUR_MAX):
        remplacee = PROPRIETE.sub(lambda m: proprietes.get(m[1], m[0]), valeur)
        if remplacee == valeur:
            break
        valeur = remplacee
    return valeur


def _exacte(version):
    """Ni propriété inconnue, ni plage (« [1.0,2.0) »), ni version mouvante."""
    return bool(version) and not re.search(r"[$\[\](),\s]", version) and version not in ("LATEST", "RELEASE")


def composants(poms):
    """Les dépendances tierces ; version vide si le dépôt ne la donne pas.

    Un module du dépôt n'est pas une dépendance tierce : il est laissé de côté."""
    par_fichier = {p.fichier: p for p in poms}
    trouves, lignees = set(), {p.fichier: _lignee(p, par_fichier) for p in poms}
    proprietes = {}
    for p in poms:
        valeurs = {}
        for ancetre in reversed(lignees[p.fichier]):
            valeurs.update(ancetre.proprietes)
        groupe = p.groupe or (p.parent[0] if p.parent else "")
        version = p.version or (p.parent[2] if p.parent else "")
        for prefixe in ("project.", "pom.", ""):
            valeurs.setdefault(f"{prefixe}groupId", groupe)
            valeurs.setdefault(f"{prefixe}version", version)
        if p.parent:
            valeurs.setdefault("project.parent.version", p.parent[2])
        proprietes[p.fichier] = valeurs
    modules = {(_resoudre(proprietes[p.fichier]["project.groupId"], proprietes[p.fichier]), p.artefact) for p in poms}
    for p in poms:
        valeurs = proprietes[p.fichier]
        gerees = {}
        for ancetre in reversed(lignees[p.fichier]):
            gerees.update({(_resoudre(g, valeurs), _resoudre(a, valeurs)): v for (g, a), v in ancetre.gerees.items()})
        for g, a, v in p.dependances:
            g, a = _resoudre(g, valeurs), _resoudre(a, valeurs)
            if (g, a) in modules:
                continue
            version = _resoudre(v or gerees.get((g, a), ""), valeurs)
            if g and a and "$" not in g + a:
                trouves.add(Composant("maven", g, a, version if _exacte(version) else "", p.fichier))
    versionnes = {(c.espace, c.nom) for c in trouves if c.version}
    return {c for c in trouves if c.version or (c.espace, c.nom) not in versionnes}
