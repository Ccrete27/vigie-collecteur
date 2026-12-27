"""Tests du collecteur. Chaque test pose son dépôt dans un dossier temporaire."""
import ast
import contextlib
import io
import json
import os
import pathlib
import tempfile
import time
import unittest

from vigie_collecteur import (algorithmes, appels, certificats, cli, collecte, contexte, cyclonedx, imports, manifestes,
                              maven, parcours, tls)

DONNEES = pathlib.Path(__file__).parent / "donnees"
PAQUET = pathlib.Path(cli.__file__).parent


def depot(fichiers):
    """Un dépôt temporaire : {chemin relatif: texte ou octets}."""
    dossier = tempfile.TemporaryDirectory()
    for relatif, contenu in fichiers.items():
        chemin = pathlib.Path(dossier.name, relatif)
        chemin.parent.mkdir(parents=True, exist_ok=True)
        (chemin.write_bytes if isinstance(contenu, bytes) else chemin.write_text)(contenu)
    return dossier


def tlv(etiquette, contenu):
    """Un élément DER : étiquette, longueur, contenu."""
    longueur = bytes([len(contenu)]) if len(contenu) < 128 else bytes([0x82]) + len(contenu).to_bytes(2, "big")
    return bytes([etiquette]) + longueur + contenu


def certificat_construit(oid_cle, oid_signature, cle_publique):
    """Pas un vrai certificat : une structure X.509 minimale, pour le lecteur DER."""
    algo, signature = tlv(0x30, tlv(0x06, oid_cle)), tlv(0x30, tlv(0x06, oid_signature))
    nom = tlv(0x30, b"")
    validite = tlv(0x30, tlv(0x17, b"260101000000Z") + tlv(0x17, b"360101000000Z"))
    spki = tlv(0x30, algo + tlv(0x03, b"\x00" + cle_publique))
    tbs = tlv(0x30, tlv(0xA0, tlv(0x02, b"\x02")) + tlv(0x02, b"\x01") + signature + nom + validite + nom + spki)
    return tlv(0x30, tbs + signature + tlv(0x03, b"\x00" + bytes(16)))


def valide_au_schema(test, cbom):
    try:
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
    except ImportError:
        if os.environ.get("VIGIE_SCHEMA_OBLIGATOIRE"):
            raise
        test.skipTest("cyclonedx-python-lib[json-validation] absent")
    erreur = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(cbom))
    test.assertIsNone(erreur, erreur)


def purls(composants):
    return sorted(c.purl for c in composants)


class Manifestes(unittest.TestCase):
    def test_package_lock_v3_avec_portee(self):
        texte = json.dumps({"lockfileVersion": 3, "packages": {
            "": {"name": "app", "version": "1.0.0"},
            "node_modules/@noble/curves": {"version": "1.4.0"},
            "node_modules/a/node_modules/b": {"version": "2.0.0"},
            "node_modules/lien": {"resolved": "packages/lien", "link": True},
            "packages/lien": {"name": "lien", "version": "0.0.1"}}})
        self.assertEqual(purls(manifestes.package_lock(texte, "package-lock.json")),
                         ["pkg:npm/%40noble/curves@1.4.0", "pkg:npm/b@2.0.0"])

    def test_package_lock_v1(self):
        texte = json.dumps({"lockfileVersion": 1, "dependencies": {
            "node-forge": {"version": "1.3.1", "dependencies": {"x": {"version": "0.1.0"}}},
            "local": {"version": "file:../local"}}})
        self.assertEqual(purls(manifestes.package_lock(texte, "p")), ["pkg:npm/node-forge@1.3.1", "pkg:npm/x@0.1.0"])

    def test_cargo_poetry_uv(self):
        source = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        texte = ('[[package]]\nname = "rustls"\nversion = "0.23.22"\n' + source
                 + '\n[[package]]\nname = "sans-version"\n' + source)
        self.assertEqual(purls(manifestes.cargo_lock(texte, "Cargo.lock")), ["pkg:cargo/rustls@0.23.22"])
        self.assertEqual(purls(manifestes.poetry_ou_uv_lock(texte, "uv.lock")), ["pkg:pypi/rustls@0.23.22"])

    def test_les_paquets_du_depot_ne_sont_pas_des_dependances(self):
        # Vaultwarden réel : sa propre caisse (1.0.0) prenait les failles du paquet publié du même nom.
        self.assertEqual(manifestes.cargo_lock('[[package]]\nname = "vaultwarden"\nversion = "1.0.0"\n', "Cargo.lock"), [])
        for source, garde in (('{ editable = "." }', False), ('{ virtual = "." }', False), ('{ directory = "x" }', False),
                              ('{ type = "directory", url = "x" }', False), ('{ type = "file", url = "x" }', False),
                              ('{ type = "git", url = "x" }', True), ('{ registry = "https://pypi.org/simple" }', True)):
            with self.subTest(source=source):
                texte = f'[[package]]\nname = "a"\nversion = "1.0"\nsource = {source}\n'
                self.assertEqual(len(manifestes.poetry_ou_uv_lock(texte, "uv.lock")), int(garde))

    def test_requirements_garde_les_versions_exactes(self):
        texte = ("cryptography==44.0.1\nrequests[socks] == 2.32.3 ; python_version >= '3.9'\n"
                 "# pyopenssl==1.0\n-r autre.txt\npaquet==1.0 \\\n    --hash=sha256:abc \\\n    --hash=sha256:def\n"
                 "a===1.0+local  # note\nb<3,==2.1\nc==1.0 --hash=sha256:abc\n")
        self.assertEqual(purls(manifestes.requirements(texte, "requirements.txt")), [
            "pkg:pypi/a@1.0+local", "pkg:pypi/b@2.1", "pkg:pypi/c@1.0", "pkg:pypi/cryptography@44.0.1",
            "pkg:pypi/paquet@1.0", "pkg:pypi/requests@2.32.3"])

    def test_requirements_dit_ce_qui_n_est_pas_fixe(self):
        # Optime réel : 29 lignes sur 45 disparaissaient, dont cryptography.
        for ligne, exigence in (("cryptography>=2.5,<49", ">=2.5,<49"), ("cryptography >= 2.5, < 49 ; python_version > '3'", ">=2.5,<49"),
                                ("cryptography", ""), ("cryptography  # sans version", ""), ("cryptography[ssh]~=44.0", "~=44.0"),
                                ("cryptography==44.*", "==44.*"), ("cryptography!=43.0", "!=43.0"), ("cryptography (>=2)", ">=2"),
                                ("cryptography @ git+https://jeton@exemple.fr/c.git", ""),
                                ("git+https://jeton@exemple.fr/c.git#egg=cryptography", ""),
                                ("-e git+https://exemple.fr/c.git@v1#egg=cryptography", ""),
                                ("cryptography>=2 --hash=sha256:abc", ">=2")):
            with self.subTest(ligne=ligne):
                self.assertEqual(manifestes.requirements(ligne + "\n", "r.txt"),
                                 [manifestes.Composant("pypi", "", "cryptography", "", "r.txt", exigence)])

    def test_requirements_ignore_ce_qui_n_est_pas_un_paquet(self):
        for ligne in ("", "# note", "-r base.txt", "-c contraintes.txt", "-e .", "./local", "dist/a.whl", "a-1.0-py3-none-any.whl",
                      "--index-url https://jeton@exemple.fr/simple", "https://exemple.fr/a.zip", "Python 3.8 ou plus", "{{ paquets }}"):
            with self.subTest(ligne=ligne):
                self.assertEqual(manifestes.requirements(ligne + "\n", "r.txt"), [])

    def test_une_version_fixee_a_cote_remplace_l_exigence(self):
        def c(nom, version, fichier):
            return manifestes.Composant("pypi", "", nom, version, fichier)
        demande = c("Mon_Paquet", "", "svc/requirements.txt")
        for fixe, reste in ((c("mon-paquet", "1.0", "svc/uv.lock"), False), (c("mon.paquet", "1.0", "uv.lock"), False),
                            (c("mon-paquet", "1.0", "autre/uv.lock"), True), (c("mon-paquet", "1.0", "sv/uv.lock"), True),
                            (c("mon-paquet", "1.0", "svc/api/uv.lock"), True), (c("autre", "1.0", "svc/uv.lock"), True),
                            # Deux lignes d'un même fichier, selon la version de Python : les deux comptent.
                            (c("mon-paquet", "1.0", "svc/requirements.txt"), True)):
            with self.subTest(fixe=fixe):
                self.assertEqual(manifestes.sans_doublons_pip({demande, fixe}), {demande, fixe} if reste else {fixe})
        maven = manifestes.Composant("maven", "g", "mon-paquet", "", "pom.xml")
        fixe = c("mon-paquet", "1.0", "uv.lock")
        self.assertEqual(manifestes.sans_doublons_pip({maven, fixe}), {maven, fixe})

    def test_pipfile_lock(self):
        texte = json.dumps({"default": {"pyjwt": {"version": "==2.9.0"}}, "develop": {"x": {"version": "*"}}})
        self.assertEqual(purls(manifestes.pipfile_lock(texte, "Pipfile.lock")), ["pkg:pypi/pyjwt@2.9.0"])

    def test_go_mod_et_la_bibliotheque_standard(self):
        texte = ("module exemple.fr/app\n\ngo 1.23.0\n\ntoolchain go1.24.3\n\n"
                 "require golang.org/x/crypto v0.31.0\nrequire (\n\tgithub.com/cloudflare/circl v1.5.0 // indirect\n)\n")
        self.assertEqual(purls(manifestes.go_mod(texte, "go.mod")), [
            "pkg:golang/github.com/cloudflare/circl@v1.5.0", "pkg:golang/golang.org/x/crypto@v0.31.0",
            "pkg:golang/stdlib@1.24.3"])
        self.assertIn("pkg:golang/stdlib@1.22", purls(manifestes.go_mod("module m\ngo 1.22\n", "go.mod")))

    def test_composer_gemfile_gradle(self):
        composer = json.dumps({"packages": [{"name": "phpseclib/phpseclib", "version": "v3.0.42"}],
                               "packages-dev": [{"name": "sans-espace", "version": "1"}]})
        self.assertEqual(purls(manifestes.composer_lock(composer, "composer.lock")),
                         ["pkg:composer/phpseclib/phpseclib@3.0.42"])
        gem = "GEM\n  remote: https://rubygems.org/\n  specs:\n    openssl (3.2.0)\n      ipaddr (>= 1)\n\nPLATFORMS\n    ruby (1.0)\n"
        self.assertEqual(purls(manifestes.gemfile_lock(gem, "Gemfile.lock")), ["pkg:gem/openssl@3.2.0"])
        gradle = "# commentaire\n#g:a:9=x\norg.bouncycastle:bctls-jdk18on:1.81=runtimeClasspath\nempty=\n"
        self.assertEqual(purls(manifestes.gradle_lockfile(gradle, "gradle.lockfile")),
                         ["pkg:maven/org.bouncycastle/bctls-jdk18on@1.81"])

    def test_lecteur_selon_le_nom(self):
        self.assertIs(manifestes.lecteur("a/requirements-dev.txt"), manifestes.requirements)
        self.assertIs(manifestes.lecteur("Cargo.lock"), manifestes.cargo_lock)
        self.assertIsNone(manifestes.lecteur("notes.txt"))


    def test_yarn_1(self):
        texte = ('# yarn lockfile v1\n\n"@noble/curves@^1.0.0", "@noble/curves@^1.4.0":\n  version "1.4.2"\n  resolved "https://r/x"\n\n'
                 'node-forge@^1.3.1:\n  version "1.3.1"\n  dependencies:\n    version "^9.9.9"\n\n'
                 'court@npm:vrai@^2.0.0:\n  version "2.1.0"\n\n"autre@npm:@o/n@^3":\n  version "3.0.0"\n\n'
                 '"local@file:../local":\n  version "0.0.1"\n\n"git@git+https://h/x.git":\n  version "0.0.2"\n')
        self.assertEqual(purls(manifestes.yarn_lock(texte, "yarn.lock")),
                         ["pkg:npm/%40noble/curves@1.4.2", "pkg:npm/%40o/n@3.0.0", "pkg:npm/node-forge@1.3.1", "pkg:npm/vrai@2.1.0"])

    def test_yarn_2_et_suivants(self):
        texte = ('__metadata:\n  version: 8\n\n"@a/b@npm:^1.0.0, @a/b@npm:^1.2.0":\n  version: 1.2.3\n  resolution: "@a/b@npm:1.2.3"\n\n'
                 '"c@npm:^2":\n  version: 2.0.0\n  resolution: "c@npm:2.0.0::__archiveUrl=https%3A%2F%2Fh"\n\n'
                 '"app@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "app@workspace:."\n\n'
                 '"c@patch:c@npm%3A2.0.0#x":\n  version: 2.0.0\n  resolution: "c@patch:c@npm%3A2.0.0#x::version=2.0.0"\n')
        self.assertEqual(purls(manifestes.yarn_lock(texte, "yarn.lock")), ["pkg:npm/%40a/b@1.2.3", "pkg:npm/c@2.0.0"])

    def test_pnpm(self):
        texte = ("lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      x:\n        version: 9.9.9\n\npackages:\n\n"
                 "  '@a/b@1.2.3':\n    resolution: {integrity: z}\n\n  c@2.0.0-rc.1:\n    resolution: {}\n\n"
                 "  /d@3.0.0(e@1.0.0):\n    dev: true\n\n  /@f/g/4.0.0:\n    dev: true\n\n  /h/5.0.0_e@1.0.0:\n    dev: true\n\n"
                 "  local@file:../x:\n    dev: true\n\nsnapshots:\n\n  z@7.0.0: {}\n")
        self.assertEqual(purls(manifestes.pnpm_lock(texte, "pnpm-lock.yaml")),
                         ["pkg:npm/%40a/b@1.2.3", "pkg:npm/%40f/g@4.0.0", "pkg:npm/c@2.0.0-rc.1", "pkg:npm/d@3.0.0", "pkg:npm/h@5.0.0"])

    def test_nuget(self):
        texte = json.dumps({"version": 1, "dependencies": {
            "net10.0": {"BouncyCastle.Cryptography": {"type": "Direct", "requested": "[2.6.2, )", "resolved": "2.6.2"},
                        "Core": {"type": "Project", "resolved": "1.0.0"}, "Sans": {"type": "Transitive"}},
            "net9.0": {"Newtonsoft.Json": {"type": "Transitive", "resolved": "13.0.3"}}}})
        self.assertEqual(purls(manifestes.nuget_lock(texte, "packages.lock.json")),
                         ["pkg:nuget/BouncyCastle.Cryptography@2.6.2", "pkg:nuget/Newtonsoft.Json@13.0.3"])
        self.assertIs(manifestes.lecteur("src/packages.lock.json"), manifestes.nuget_lock)
        self.assertIs(manifestes.lecteur("yarn.lock"), manifestes.yarn_lock)
        self.assertIs(manifestes.lecteur("pnpm-lock.yaml"), manifestes.pnpm_lock)


class NonLus(unittest.TestCase):
    def non_lus(self, fichiers):
        return manifestes.non_lus(sorted(fichiers), fichiers.get)

    def test_format_sans_lecteur(self):
        self.assertEqual(self.non_lus({"a/bun.lock": "", "go.mod": ""}), [("a/bun.lock", "bun.lock")])

    def test_manifeste_sans_verrou(self):
        cas = {"package.json": '{"devDependencies": {"a": "^1"}}', "Cargo.toml": '[dependencies]\nx = "1"\n',
               "composer.json": '{"require": {"a/b": "1"}}', "Gemfile": "gem 'rails'\n",
               "pyproject.toml": '[project]\ndependencies = [\n  "x",\n]\n', "build.gradle": "  implementation 'a:b:1'\n",
               "build.gradle.kts": 'api("a:b:1")\n'}
        for nom, texte in cas.items():
            with self.subTest(nom=nom):
                self.assertEqual(self.non_lus({f"x/{nom}": texte}), [(f"x/{nom}", nom)])
        self.assertEqual(self.non_lus({"App/App.csproj": '<PackageReference Include="x" />'}), [("App/App.csproj", ".csproj")])

    def test_manifeste_sans_dependance(self):
        self.assertEqual(self.non_lus({"package.json": '{"dependencies": {}}', "Cargo.toml": "[package]\n",
                                       "pyproject.toml": "[tool.ruff]\n", "build.gradle": "plugins {}\n", "A.csproj": "<Project/>"}), [])
        self.assertEqual(manifestes.non_lus(["package.json"], lambda c: None), [])     # trop lourd

    def test_un_verrou_du_dossier_ou_au_dessus_couvre(self):
        manifeste = '{"dependencies": {"a": "1"}}'
        self.assertEqual(self.non_lus({"package.json": manifeste, "p/a/package.json": manifeste, "yarn.lock": ""}), [])
        self.assertEqual(self.non_lus({"a/package.json": manifeste, "a/package-lock.json": ""}), [])
        self.assertEqual(self.non_lus({"a/package.json": manifeste, "b/yarn.lock": ""}), [("a/package.json", "package.json")])
        self.assertEqual(self.non_lus({"package.json": manifeste, "b/yarn.lock": ""}), [("package.json", "package.json")])


def pom(corps, espace=' xmlns="http://maven.apache.org/POM/4.0.0"'):
    return f'<?xml version="1.0"?>\n<project{espace}>{corps}</project>\n'


def dependance(groupe, artefact, version=""):
    version = f"<version>{version}</version>" if version else ""
    return f"<dependency><groupId>{groupe}</groupId><artifactId>{artefact}</artifactId>{version}</dependency>"


class Maven(unittest.TestCase):
    PARENT = pom("<groupId>fr.ex</groupId><artifactId>parent</artifactId><version>1.0</version>"
                 "<properties><bc.version>1.${mineure}</bc.version><mineure>80</mineure></properties>"
                 "<dependencyManagement><dependencies>" + dependance("org.bouncycastle", "bcprov", "${bc.version}")
                 + dependance("org.x", "jamais", "9") + "</dependencies></dependencyManagement>")

    def composants(self, fichiers):
        return purls(maven.composants([maven.lire(t, f) for f, t in fichiers.items()]))

    def module(self, dependances, parent="<artifactId>parent</artifactId>", reste=""):
        return pom(f"<parent><groupId>fr.ex</groupId>{parent}<version>1.0</version></parent><artifactId>module</artifactId>"
                   f"{reste}<dependencies>{dependances}</dependencies>")

    def test_version_du_fichier(self):
        texte = pom("<properties><v>2.0</v></properties><dependencies>" + dependance("a", "b", "1.0") + dependance("a", "c", "${v}")
                    + dependance("a", "plage", "[1.0,2.0)") + dependance("a", "inconnue", "${absente}")
                    + dependance("${absent}", "d", "1") + "</dependencies>", espace="")
        self.assertEqual(self.composants({"pom.xml": texte}),
                         ["pkg:maven/a/b@1.0", "pkg:maven/a/c@2.0", "pkg:maven/a/inconnue", "pkg:maven/a/plage"])

    def test_version_du_parent(self):
        self.assertEqual(self.composants({"pom.xml": self.PARENT, "m/pom.xml": self.module(dependance("org.bouncycastle", "bcprov"))}),
                         ["pkg:maven/org.bouncycastle/bcprov@1.80"])

    def test_le_module_l_emporte_sur_le_parent(self):
        module = self.module(dependance("org.bouncycastle", "bcprov"), reste="<properties><mineure>81</mineure></properties>")
        self.assertEqual(self.composants({"pom.xml": self.PARENT, "m/pom.xml": module}), ["pkg:maven/org.bouncycastle/bcprov@1.81"])

    def test_un_parent_exterieur_ne_donne_pas_de_version(self):
        for parent in ("<artifactId>autre</artifactId>", "<artifactId>parent</artifactId><relativePath/>"):
            with self.subTest(parent=parent):
                self.assertEqual(self.composants({"pom.xml": self.PARENT,
                                                  "m/pom.xml": self.module(dependance("org.bouncycastle", "bcprov"), parent)}),
                                 ["pkg:maven/org.bouncycastle/bcprov"])

    def test_relative_path_vers_un_dossier(self):
        parent = "<artifactId>parent</artifactId><relativePath>../commun</relativePath>"
        self.assertEqual(self.composants({"commun/pom.xml": self.PARENT,
                                          "m/pom.xml": self.module(dependance("org.bouncycastle", "bcprov"), parent)}),
                         ["pkg:maven/org.bouncycastle/bcprov@1.80"])

    def test_un_module_du_depot_n_est_pas_une_dependance(self):
        self.assertEqual(self.composants({"pom.xml": self.PARENT, "m/pom.xml": self.module(""),
                                          "n/pom.xml": self.module(dependance("fr.ex", "module", "1.0"))}), [])
        module = self.module(dependance("${project.groupId}", "parent", "${project.version}") + dependance("fr.ex", "ailleurs", "${project.version}"))
        self.assertEqual(self.composants({"pom.xml": self.PARENT, "m/pom.xml": module}), ["pkg:maven/fr.ex/ailleurs@1.0"])

    def test_une_version_connue_ailleurs_suffit(self):
        module = pom("<artifactId>n</artifactId><dependencies>" + dependance("a", "b") + "</dependencies>")
        self.assertEqual(self.composants({"m/pom.xml": pom("<artifactId>m</artifactId><dependencies>" + dependance("a", "b", "3") + "</dependencies>"),
                                          "n/pom.xml": module}), ["pkg:maven/a/b@3"])

    def test_boucles(self):
        boucle = pom("<parent><groupId>g</groupId><artifactId>a</artifactId><relativePath>pom.xml</relativePath></parent>"
                     "<artifactId>a</artifactId><properties><x>${y}</x><y>${x}</y></properties><dependencies>"
                     + dependance("g", "b", "${x}") + "</dependencies>")
        self.assertEqual(self.composants({"pom.xml": boucle}), ["pkg:maven/g/b"])

    # La vraie sortie de maven-dependency-plugin 3.7.0 sur un projet à deux modules.
    ARBRE = ("fr.ex:app:jar:1.0\n"
             "+- fr.ex:module:jar:1.0:compile\n"
             "|  \\- org.bouncycastle:bcpkix-jdk18on:jar:1.78.1:compile\n"
             "|     +- org.bouncycastle:bcprov-jdk18on:jar:1.78.1:compile\n"
             "|     \\- org.bouncycastle:bcutil-jdk18on:jar:1.78.1:runtime (optional)\n"
             "+- org.junit.jupiter:junit-jupiter:jar:5.11.0:test\n"
             "\\- io.netty:netty-transport-native-epoll:jar:linux-x86_64:4.1.112.Final:provided\n"
             "   \\- io.netty:netty-common:jar:4.1.112.Final:system\n")
    TOUTES = ("pkg:maven/io.netty/netty-common@4.1.112.Final",
              "pkg:maven/io.netty/netty-transport-native-epoll@4.1.112.Final",
              "pkg:maven/org.bouncycastle/bcpkix-jdk18on@1.78.1", "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1",
              "pkg:maven/org.bouncycastle/bcutil-jdk18on@1.78.1", "pkg:maven/org.junit.jupiter/junit-jupiter@5.11.0")

    def collecter(self, fichiers):
        with depot(fichiers) as racine:
            return collecte.collecter(racine)

    def app(self, *dependances):
        return pom("<groupId>fr.ex</groupId><artifactId>app</artifactId><version>1.0</version><dependencies>"
                   + "".join(dependances) + "</dependencies>")

    def test_la_liste_de_maven_donne_les_indirectes(self):
        app = self.app(dependance("org.junit.jupiter", "junit-jupiter", "5.11.0"),
                       dependance("io.netty", "netty-transport-native-epoll"))
        module = pom("<groupId>fr.ex</groupId><artifactId>module</artifactId>")
        for liste in ("app/dependances-maven.txt", "dependances-maven.txt"):      # à côté du pom.xml, ou ailleurs
            with self.subTest(liste=liste):
                inventaire = self.collecter({"app/pom.xml": app, "module/pom.xml": module, liste: "\ufeff" + self.ARBRE})
                self.assertEqual(purls(inventaire.composants), list(self.TOUTES))
                self.assertEqual({c.fichier for c in inventaire.composants}, {liste})
                self.assertEqual((inventaire.releve_maven.directes, inventaire.releve_maven.perimees,
                                  inventaire.releve_maven.inconnues, inventaire.illisibles), ([], [], [], []))
                self.assertNotIn("Maven :", cli.resume(inventaire))

    def test_plusieurs_projets_dans_une_liste(self):
        deux = "fr.ex:app:jar:1.0\n\\- a:b:jar:1:compile\nfr.ex:module:pom:tests:1.0\n\\- a:c:jar:2:compile\n"
        inventaire = self.collecter({"pom.xml": self.app(), "m/pom.xml": pom("<groupId>fr.ex</groupId><artifactId>module</artifactId>"),
                                     "dependances-maven.txt": deux})
        self.assertEqual(purls(inventaire.composants), ["pkg:maven/a/b@1", "pkg:maven/a/c@2"])

    def test_un_module_sans_liste_garde_ses_directes(self):
        inventaire = self.collecter({
            "app/pom.xml": self.app(), "app/dependances-maven.txt": "fr.ex:app:jar:1.0\n\\- a:b:jar:1:compile\n",
            "autre/pom.xml": pom("<groupId>fr.ex</groupId><artifactId>autre</artifactId><dependencies>"
                                 + dependance("c", "d", "2") + "</dependencies>")})
        self.assertEqual(purls(inventaire.composants), ["pkg:maven/a/b@1", "pkg:maven/c/d@2"])
        self.assertEqual(inventaire.releve_maven.directes, ["autre/pom.xml"])
        self.assertEqual(inventaire.releve_maven.perimees, [])
        resume = cli.resume(inventaire)
        self.assertIn("seules les dépendances directes sont lues dans 1 pom.xml (ex. autre/pom.xml)", resume)
        self.assertIn("lancez « mvn dependency:tree -DoutputFile=dependances-maven.txt » à la racine", resume)

    def test_une_liste_perimee_se_dit(self):
        liste = "fr.ex:app:jar:1.0\n\\- a:b:jar:1:compile\n"
        for nom, version, perimee in (("b", "1", False), ("b", "", False), ("b", "2", True), ("c", "", True)):
            with self.subTest(nom=nom, version=version):
                inventaire = self.collecter({"pom.xml": self.app(dependance("a", nom, version)), "dependances-maven.txt": liste})
                self.assertEqual(inventaire.releve_maven.perimees, [("dependances-maven.txt", "pom.xml")] if perimee else [])
                self.assertEqual(inventaire.releve_maven.directes, ["pom.xml"] if perimee else [])
                self.assertEqual("dependances-maven.txt ne correspond plus à pom.xml" in cli.resume(inventaire), perimee)
                self.assertIn("pkg:maven/a/b@1", purls(inventaire.composants))
                if perimee:
                    self.assertIn(f"pkg:maven/a/{nom}" + (f"@{version}" if version else ""), purls(inventaire.composants))

    def test_une_liste_sans_projet_connu_n_est_pas_lue(self):
        inventaire = self.collecter({"pom.xml": self.app(), "dependances-maven.txt": "x:y:jar:1\n\\- a:b:jar:1:compile\n"})
        self.assertEqual(inventaire.composants, [])
        self.assertEqual(inventaire.releve_maven.inconnues, [("dependances-maven.txt", "x:y")])
        self.assertIn("aucun pom.xml du dépôt ne décrit x:y", cli.resume(inventaire))

    def test_une_liste_illisible_n_est_jamais_a_moitie_lue(self):
        for texte in ("", "\n", "\\- a:b:jar:1:compile\n", "fr.ex:app:jar:1.0\n\\- a:b:jar:1:compile\nautre chose\n",
                      "fr.ex:app:jar:1.0\n\\- (a:b:jar:1:compile - omitted for duplicate)\n",
                      "\nThe following files have been resolved:\n   a:b:jar:1:compile\n"):
            with self.subTest(texte=texte):
                inventaire = self.collecter({"pom.xml": self.app(dependance("c", "d", "2")), "dependances-maven.txt": texte})
                self.assertEqual(purls(inventaire.composants), ["pkg:maven/c/d@2"])
                self.assertEqual([f for f, _ in inventaire.illisibles], ["dependances-maven.txt"])
                self.assertIn("mvn dependency:tree", inventaire.illisibles[0][1])

    def test_refuse(self):
        for texte in ('<!DOCTYPE p [<!ENTITY a "b">]><project/>', "<project>", "<autre/>"):
            with self.subTest(texte=texte), self.assertRaises(ValueError):
                maven.lire(texte, "pom.xml")


class Algorithmes(unittest.TestCase):
    def cas(self, ligne, attendu):
        self.assertEqual(sorted(algorithmes.dans_la_ligne(ligne)), sorted(attendu), ligne)

    def test_reconnait(self):
        self.cas('key, _ := rsa.GenerateKey(rand.Reader, 2048)', ["rsa"])
        self.cas('KeyPairGenerator.getInstance("RSA")', ["rsa"])
        self.cas("from cryptography.hazmat.primitives.asymmetric import ec, ed25519", ["ed25519"])
        self.cas("curve := ecdh.X25519()", ["ecdh", "x25519"])
        self.cas("CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}", ["x25519mlkem768"])
        self.cas("import mlkem from '@noble/post-quantum/ml-kem'", ["ml-kem"])
        self.cas("sig = ML_DSA_65.sign(sk, msg)", ["ml-dsa"])
        self.cas("SLH-DSA-SHA2-128s", ["slh-dsa"])
        self.cas("h = hashlib.md5(data)", ["md5"])
        self.cas("MessageDigest.getInstance(\"SHA-1\")", ["sha-1"])
        self.cas('Cipher.getInstance("DESede/CBC/PKCS5Padding")', ["3des"])
        self.cas("ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:DHE-RSA-AES128;", ["ecdh", "ecdsa", "dh", "rsa"])
        self.cas("DSA_generate_parameters_ex(dsa, 2048)", ["dsa"])

    def test_reconnait_un_nom_en_minuscules_entre_guillemets(self):
        """Node nomme le type de clé par une chaîne : generateKeyPair('rsa', …) (0.3.2)."""
        self.cas("await generateKeyPairAsync('rsa', {", ["rsa"])
        self.cas('generateKeyPairSync("rsa-pss", options)', ["rsa"])
        self.cas("generateKeyPair(`rsa`, options)", ["rsa"])
        self.cas("generateKeyPairSync('dsa', options)", ["dsa"])
        self.cas("rsa = dsa", [])
        self.cas("cle = 'rsa\"", [])                               # guillemets dépareillés
        self.cas("nom = 'universa' + 'rsaquo' + 'dsatur'", [])

    def test_reconnait_les_noms_jose_et_dotnet(self):
        for nom in ("RS256", "RS384", "RS512", "PS256"):
            self.cas(f"alg = {nom}", ["rsa"])
        for nom in ("ES256", "ES256K", "ES384", "ES512"):
            self.cas(f"alg = {nom}", ["ecdsa"])
        self.cas("using var cle = ECDsa.Create(courbe);", ["ecdsa"])
        self.cas("var cle = new ECDsaCng(256);", ["ecdsa"])
        self.cas("ECDiffieHellman.Create()", ["ecdh"])
        self.cas("alg = HS256; AES256; ES2560; RS128; XRS256; ES6", [])

    def test_ne_confond_pas(self):
        self.cas("ML-DSA-44 et SLH-DSA", ["ml-dsa", "slh-dsa"])   # pas DSA
        self.cas("ECDSA_sign(...)", ["ecdsa"])                    # pas DSA
        self.cas("description = 'DES pommes'", [])
        self.cas('{"id": "DSA-5678"}', [])                          # avis de sécurité Debian
        self.cas("parsersa = 1; universal = 2; pkcs1 = 3", [])
        self.cas("sha256 = hashlib.sha256()", [])


class NomsParLangage(unittest.TestCase):
    """Les noms propres à .NET, PHP, Ruby et Rust."""

    def test_noms(self):
        for ligne, attendu in (
            ("OPENSSL_KEYTYPE_RSA", ["rsa"]), ("OPENSSL_KEYTYPE_EC", ["ec"]), ("OPENSSL_KEYTYPE_DSA", ["dsa"]),
            ("OPENSSL_KEYTYPE_DH", ["dh"]), ("openssl_dh_compute_key($a)", ["dh"]), ("OPENSSL_ALGO_SHA1", ["sha-1"]),
            ("OPENSSL_ALGO_MD5", ["md5"]), ("OPENSSL_ALGO_SHA256", []),
            ("sodium_crypto_sign_keypair()", ["ed25519"]), ("sodium.crypto_sign(m)", ["ed25519"]),
            ("sodium_crypto_box($m)", ["x25519"]), ("sodium_crypto_kx_keypair()", ["x25519"]),
            ("sodium_crypto_scalarmult($a)", ["x25519"]), ("sodium_crypto_scalarmult_ristretto255($a)", []),
            ("sodium_crypto_secretbox($m)", []),
            ("PKey::EC.new", ["ec"]), ("PKey::DH.new", ["dh"]), ('getInstance("EC")', ["ec"]), ("ECCurve.X", ["ec"]),
            ("elliptic.P256()", ["ec"]), ("prime256v1", ["ec"]), ("secp256k1", ["ec"]), ("secp384r1", ["ec"]),
            ("secp521r1", ["ec"]),
            ("MLKem.Generate", ["ml-kem"]), ("MLDsa.Import", ["ml-dsa"]), ("SlhDsa.Import", ["slh-dsa"]),
            ("libcrux_ml_kem::x", ["ml-kem"]), ("ml_kem::x", ["ml-kem"]), ("ml_dsa::x", ["ml-dsa"]),
            ("libcrux_ml_dsa::x", ["ml-dsa"]), ("slh_dsa::x", ["slh-dsa"]),
            ("ed25519_dalek::x", ["ed25519"]), ("x25519_dalek::x", ["x25519"]), ("curve25519_dalek::x", []),
            ("MD5CryptoServiceProvider", ["md5"]), ("SHA1Managed", ["sha-1"]), ("DESCryptoServiceProvider", ["3des"]),
            ("TripleDESCng", ["3des"]), ("DSACryptoServiceProvider", ["dsa"]),
        ):
            with self.subTest(ligne=ligne):
                self.assertEqual(algorithmes.dans_la_ligne(ligne), attendu)


class Contexte(unittest.TestCase):
    """Où se trouve une occurrence : le contexte le plus fort de la ligne."""

    def releve(self, fichiers):
        with depot(fichiers) as racine:
            inventaire = collecte.collecter(racine)
        return sorted(u for liste in inventaire.usages.values() for u in liste)

    def test_python(self):
        self.assertEqual(self.releve({"a.py": (
            "# RSA en commentaire\n"
            "algo = 'RSA'\n"
            "rsa.encrypt(m)  # RSA\n"
            '"""\nmd5 dans une docstring\n"""\n'
            "h = hashlib.md5('# pas un commentaire')\n"
            "s = 'chaine # avec dièse' ; t = sha1(x)\n")}), [
            ("a.py", 1, "commentaire"),
            ("a.py", 2, "chaine"),
            ("a.py", 3, "code"),
            ("a.py", 5, "chaine"),
            ("a.py", 7, "code"),
            ("a.py", 8, "code"),
        ])

    def test_langages_a_accolades(self):
        self.assertEqual(self.releve({
            "a.go": "/* RSA\n   encore RSA */ x := rsa.GenerateKey()\ny := `md5\nmd5`\nz := \"a\\\"md5\" // md5\n",
            "b.rs": "fn f<'a>(x: &'a str) -> &'a str { rsa::sign(x) } // RSA\n",
            "c.js": "const s = \"// pas un commentaire\"; md5(s)\n",
        }), [
            ("a.go", 1, "commentaire"),
            ("a.go", 2, "code"),
            ("a.go", 3, "chaine"),
            ("a.go", 4, "chaine"),
            ("a.go", 5, "chaine"),
            ("b.rs", 1, "code"),
            ("c.js", 1, "code"),
        ])

    def test_une_chaine_non_fermee_s_arrete_a_la_fin_de_la_ligne(self):
        self.assertEqual(self.releve({"a.c": "char *s = \"RSA\nmd5(x);\n"}),
                         [("a.c", 1, "chaine"), ("a.c", 2, "code")])

    def test_configuration_et_tests(self):
        self.assertEqual(self.releve({
            "nginx.conf": "# ancien : DHE-RSA\nssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n",
            "tests/test_a.py": "rsa.encrypt(m)\n",
            "src/b_test.go": "rsa.GenerateKey()\n",
            "src/c.spec.ts": "md5(x)\n",
            "src/attestation.py": "rsa.encrypt(m)\n",
        }), [
            ("nginx.conf", 1, "commentaire"), ("nginx.conf", 1, "commentaire"),     # DH et RSA
            ("nginx.conf", 2, "configuration"), ("nginx.conf", 2, "configuration"),  # ECDH et RSA
            ("src/attestation.py", 1, "code"),
            ("src/b_test.go", 1, "test"),
            ("src/c.spec.ts", 1, "test"),
            ("tests/test_a.py", 1, "test"),
        ])

    def test_est_un_test(self):
        for chemin in ("tests/a.py", "pkg/__tests__/x.js", "a/testdata/b.go", "test_x.py", "x_test.go",
                       "FooTest.java", "FooTests.kt", "FooTests.vb", "FooTests.fs", "x.test.tsx", "user_spec.rb", "Spec/a.cs"):
            with self.subTest(chemin=chemin):
                self.assertTrue(contexte.est_un_test(chemin))
        for chemin in ("src/latest.py", "contest/a.py", "attestation.go", "testament.java", "src/tester.js",
                       "src/latest_news.py", "bin/test", "src/protest_spec.md", "src/donnees.test.json"):
            with self.subTest(chemin=chemin):
                self.assertFalse(contexte.est_un_test(chemin))


class Bruit(unittest.TestCase):
    """Ce qui nomme un algorithme sans s'en servir : textes traduits et noms de données."""

    def test_fichiers_de_traduction(self):
        for chemin in ("apps/x/l10n/fr.js", "lang/pt_BR/auth.php", "locales/zh-Hans-CN.ts", "a/i18n/sr@latin.js",
                       "theme/messages/messages_uk.properties", "messages.properties"):
            with self.subTest(chemin=chemin):
                self.assertTrue(contexte.est_une_traduction(chemin))
        for chemin in ("src/i18n/chargeur.js", "fr/outil.js", "application_fr.properties", "conf/messages_fr.conf",
                       "l10n.js", "lang/Parser.php"):
            with self.subTest(chemin=chemin):
                self.assertFalse(contexte.est_une_traduction(chemin))

    def test_noms_de_donnees(self):
        for ligne, extension in (("x.sha1", ".js"), ("$this->md5;", ".php"), ("f?.sha1 || ''", ".ts"), ("{ sha1: a }", ".js"),
                                 ("t.string :sha1, null: false", ".rb"), ("a[0].md5 = 1", ".js"), ("h.sha_1)", ".go")):
            with self.subTest(ligne=ligne):
                self.assertTrue(contexte.est_un_nom_de_donnee(ligne, min(p for p in (ligne.find("sha"), ligne.find("md5"))
                                                                         if p >= 0), extension))
        for ligne, extension in (("x.sha1()", ".js"), ("forge.x.sha1.create()", ".js"), ("sha1::digest(x)", ".rs"),
                                 ("hashlib.sha1, x", ".py"), ("Algo.sha1", ".cs"), ("Sorte.sha1", ".cs"), ("sha1(x)", ".php"), ("sha1 = 1", ".py"),
                                 ("digest(:sha1)", ".rb"), ("t :sha1", ".js"), ("a::sha1", ".rb"), ("c ? a :md5", ".php"),
                                 ("md.sha1", ".js"), ("a::md5: 1", ".js")):
            with self.subTest(ligne=ligne):
                self.assertFalse(contexte.est_un_nom_de_donnee(ligne, min(p for p in (ligne.find("sha1"), ligne.find("md5"))
                                                                          if p >= 0), extension))
        self.assertFalse(contexte.est_un_nom_de_donnee("x.SHA1", 2, ".js"))

    def test_contextes_du_collecteur(self):
        with depot({
            "l10n/fr.js": "t = { \"RSA key\": \"Clé RSA\" };\nRSA.f();\nx = 'RSA'; // RSA\n",
            "lang/fr.php": "openssl_sign('RSA');\n",
            "messages_fr.properties": "aide=Clé RSA\n# RSA\n",
            "tests/l10n/fr.js": "x = 'RSA';\n",
            "a.rb": "OpenSSL::X\nt.string :sha1\nOpenSSL::Digest.new(x.sha1)\nx.sha1; y = 'sha1'\nDigest::SHA1.new(x.sha1)\nx.sha1 # sha1\n'f.sha1 a'\n",
        }) as racine:
            inventaire = collecte.collecter(racine)
        self.assertEqual(inventaire.usages["rsa"], [
            ("l10n/fr.js", 1, "traduction"), ("l10n/fr.js", 2, "code"), ("l10n/fr.js", 3, "traduction"),
            ("lang/fr.php", 1, "traduction"),
            ("messages_fr.properties", 1, "traduction"), ("messages_fr.properties", 2, "commentaire"),
            ("tests/l10n/fr.js", 1, "test")])
        # Le plus fort l'emporte sur la ligne ; un nom de donnée n'appelle rien.
        self.assertEqual(inventaire.usages["sha-1"], [("a.rb", 2, "nom"), ("a.rb", 3, "nom"), ("a.rb", 4, "chaine"),
                                                      ("a.rb", 5, "code"), ("a.rb", 6, "nom"), ("a.rb", 7, "chaine")])
        self.assertEqual(dict(inventaire.appels), {})

    def test_magasin_d_autorites(self):
        pem = (DONNEES / "ec-p256.pem").read_bytes()
        n = certificats.AUTORITES_MIN
        with depot({"ca-bundle.crt": pem * n, "chaine.pem": pem * (n - 1)}) as racine:
            inventaire = collecte.collecter(racine)
        self.assertEqual({f for f, _ in inventaire.certificats}, {"chaine.pem"})
        self.assertEqual(inventaire.autorites, [("ca-bundle.crt", n)])
        self.assertIn(f"Magasin d'autorités laissé de côté : ca-bundle.crt ({n} certificats)", cli.resume(inventaire))
        cbom = cyclonedx.document(inventaire)
        self.assertEqual(cbom["metadata"]["properties"], [{"name": "vigie:certificats-d-autorites", "value": str(n)}])
        self.assertNotIn("ca-bundle", json.dumps(cbom))
        valide_au_schema(self, cbom)


class Imports(unittest.TestCase):
    """Les bibliothèques crypto que le code importe, langage par langage."""

    def cles(self, lignes, extension):
        return [cle for cle, _, _ in imports.dans_le_texte(lignes.splitlines(), extension)]

    def test_python(self):
        self.assertEqual(self.cles(
            "from cryptography.hazmat.primitives import hashes\n"
            "import os, ssl\n"
            "import nacl.public as p\n"
            "from Cryptodome.Cipher import AES\n"
            "import OpenSSL\n"
            "import oqs\n"
            "import naclx\n"
            "import cryptographie\n"
            "x = 1  # import ssl\n", ".py"),
            ["python-cryptography", "python-ssl", "pynacl", "pycryptodome", "pyopenssl", "liboqs-python"])

    def test_javascript_et_typescript(self):
        self.assertEqual(self.cles(
            "import { ml_kem768 } from '@noble/post-quantum/ml-kem';\n"
            "import * as c from \"@noble/curves/ed25519\";\n"
            "const crypto = require('node:crypto');\n"
            "const tls = require(\"tls\");\n"
            "import 'crypto-js';\n"
            "const forge = await import('node-forge');\n"
            "import nacl from 'tweetnacl'; import s from 'libsodium-wrappers';\n"
            "import { jwtVerify } from 'jose';\n"
            "import x from 'cryptographie'; import y from 'crypto/x';\n"
            "monobjet.require('crypto');\n", ".ts"),
            ["noble-post-quantum", "noble-curves", "node-crypto", "node-crypto", "crypto-js", "node-forge",
             "tweetnacl", "libsodium-js", "jose", "node-crypto"])

    def test_go_import_seul_et_bloc(self):
        trouves = imports.dans_le_texte((
            "package m\n"
            "import \"crypto\"\n"
            "import (\n"
            "\t\"fmt\"\n"
            "\tx \"golang.org/x/crypto/ssh\"\n"
            "\t\"crypto/mlkem\"\n"
            "\t\"github.com/cloudflare/circl/kem/hybrid\"\n"
            ")\n"
            "import \"cryptox\"\n"
            "var noms = []string{\n"
            "\t\"crypto/rand\",\n"
            "}\n").splitlines(), ".go")
        self.assertEqual(trouves, [("go-crypto", 2, (2, 0)), ("go-x-crypto", 5, (3, 0)), ("go-crypto", 6, (3, 0)),
                                   ("circl", 7, (3, 0))])

    def test_rust(self):
        self.assertEqual(self.cles(
            "use ring::aead;\n"
            "pub use rustls::ClientConfig;\n"
            "pub(crate) use ::aws_lc_rs::kem;\n"
            "extern crate openssl;\n"
            "use sodiumoxide::crypto::box_;\n"
            "use oqs::kem;\n"
            "use ringx::a;\n", ".rs"),
            ["ring", "rustls", "aws-lc-rs", "rust-openssl", "sodiumoxide", "rust-oqs"])
        self.assertEqual(self.cles("use crate::ring;\n", ".rs"), [])

    def test_rust_chaque_paquet_du_catalogue(self):
        attendus = {"rsa": "rust-rsa", "dsa": "rust-dsa", "ecdsa": "rust-ecdsa", "p256": "rust-p256", "p384": "rust-p384",
                    "p521": "rust-p521", "k256": "rust-k256", "ml_kem": "rust-ml-kem", "ml_dsa": "rust-ml-dsa",
                    "slh_dsa": "rust-slh-dsa", "libcrux_ml_kem": "libcrux-ml-kem", "libcrux_ml_dsa": "libcrux-ml-dsa",
                    "ed25519_dalek": "ed25519-dalek", "x25519_dalek": "x25519-dalek",
                    "curve25519_dalek": "curve25519-dalek", "boring": "rust-boring", "native_tls": "rust-native-tls",
                    "jsonwebtoken": "rust-jsonwebtoken", "josekit": "rust-josekit", "snow": "rust-snow",
                    "hpke": "rust-hpke"}
        for module, cle in attendus.items():
            with self.subTest(module=module):
                self.assertEqual(self.cles(f"use {module}::X;\n", ".rs"), [cle])
                self.assertEqual(self.sans(f"let x = {module}::X;\n", ".rs"), [(cle, 1, module)])

    def test_java_et_kotlin(self):
        self.assertEqual(self.cles(
            "import javax.crypto.Cipher;\n"
            "import static java.security.KeyPairGenerator.getInstance;\n"
            "import javax.net.ssl.SSLContext\n"
            "import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;\n"
            "import java.securityx.A;\n", ".kt"),
            ["java-jca", "java-jca", "java-jca", "bouncy-castle"])

    def test_c_et_cpp(self):
        self.assertEqual(self.cles(
            "#include <openssl/evp.h>\n"
            "#  include \"sodium.h\"\n"
            "#include <mbedtls/ssl.h>\n"
            "#include <psa/crypto.h>\n"
            "#include <botan/pubkey.h>\n"
            "#include <wolfssl/ssl.h>\n"
            "#include <gnutls/gnutls.h>\n"
            "#include <oqs/oqs.h>\n"
            "#import <sodium/crypto_box.h>\n"
            "#include <stdio.h>\n"
            "#include <sodium.hpp>\n", ".cpp"),
            ["openssl", "libsodium", "mbedtls", "mbedtls", "botan", "wolfssl", "gnutls", "liboqs", "libsodium"])

    def test_php_et_ruby(self):
        self.assertEqual(self.cles(
            "use phpseclib3\\Crypt\\RSA;\n"
            "use \\ParagonIE\\Halite\\KeyFactory;\n"
            "use function Defuse\\Crypto\\Crypto;\n"
            "use App\\Crypto;\n", ".php"), ["phpseclib", "halite", "defuse-php-encryption"])
        self.assertEqual(self.cles("require 'openssl'\nrequire(\"rbnacl\")\nrequire 'openssl_x'\n", ".rb"),
                         ["ruby-openssl", "rbnacl"])

    def test_csharp(self):
        self.assertEqual(self.cles(
            "using System.Security.Cryptography;\n"
            "global using System.Security.Cryptography.X509Certificates;\n"
            "using static System.Net.Security.SslStream;\n"
            "using Xml = global::System.Security.Cryptography.Xml.EncryptedXml;\n"
            "using Microsoft.IdentityModel.Tokens;\n"
            "using System.IdentityModel.Tokens.Jwt;\n"
            "using Microsoft.IdentityModel.JsonWebTokens;\n"
            "using Org.BouncyCastle.Crypto;\n"
            "using NSec.Cryptography;\n"
            "using Sodium;\n"
            "using Jose;\n"
            "using System.Security.Claims;\n"
            "using (Jose.Ouvrir()) { }\n"
            "using var cle = Jose.Cle;\n"
            "using Jose.Cle cle = Nouvelle();\n"
            "using Sodiumx;\n", ".cs"),
            ["dotnet-crypto"] * 4 + ["dotnet-identitymodel"] * 3
            + ["bouncy-castle-dotnet", "nsec", "sodium-core", "jose-jwt"])

    def test_une_chaine_d_une_ligne_s_arrete_a_la_fin_de_la_ligne(self):
        self.assertEqual(contexte.masques('a = "x\\\nb = 1\n"y" z', ".c"), ["ccccsss", "ccccc", "ssscc"])
        self.assertEqual(contexte.masques("a /* b\nc", ".c"), ["ccmmmm", "m"])

    def test_les_noms_de_swift_et_x_wing(self):
        for ligne, attendu in (("kSecAttrKeyTypeRSA", ["rsa"]), ("_RSA.Signing.PrivateKey", ["rsa"]),
                               ("kSecAttrKeyTypeECSECPrimeRandom", ["ec"]), ("X-Wing", ["x-wing"]),
                               ("sodium.crypto_kem_xwing_keypair()", ["x-wing"]), ("XWingMLKEM768X25519", ["x-wing"]),
                               ("Boxwing", []), ("P256.Signature", []), ("Curve25519.Signing", ["ed25519"]),
                               ("Curve25519.KeyAgreement", ["x25519"])):
            with self.subTest(ligne=ligne):
                self.assertEqual(algorithmes.dans_la_ligne(ligne), attendu)

    def test_vb(self):
        self.assertEqual(self.cles(
            "Imports System.Security.Cryptography\n"
            "imports Xml = Global.System.Security.Cryptography.Xml\n"
            "Imports System.Text, NSec.Cryptography , J = Jose\n"
            "Imports System.Text\n"
            "Dim Imports2 = Jose.X\n", ".vb"), ["dotnet-crypto"] * 2 + ["nsec", "jose-jwt"])

    def test_fsharp(self):
        texte = ("open System.Security.Cryptography\n    open type System.Security.Cryptography.RSA\n"
                 "open global.Org.BouncyCastle.Crypto\nopen System.IO\nopenJose x\n")
        for extension in (".fs", ".fsx", ".fsi"):
            self.assertEqual(self.cles(texte, extension), ["dotnet-crypto"] * 2 + ["bouncy-castle-dotnet"])

    def test_swift(self):
        self.assertEqual(self.cles(
            "import CryptoKit\n"
            "import struct CryptoKit.SHA256\n"
            "@preconcurrency import Security\n"
            "@_spi(Interne) @_exported public import Crypto\n"
            "internal import _CryptoExtras\n"
            "    import X509\n"
            "import NIOSSL\nimport CryptoSwift\nimport Sodium\nimport JWTKit\nimport CommonCrypto\nimport OpenSSL\n"
            "#if canImport(CryptoKit)\n"
            "import CryptoKitMaison\nimport Foundation\nimportCrypto()\n", ".swift"),
            ["apple-crypto"] * 3 + ["swift-crypto"] * 2
            + ["swift-certificates", "swift-nio-ssl", "cryptoswift", "swift-sodium", "jwt-kit", "apple-crypto", "openssl"])

    def test_jetons_de_php_et_ruby(self):
        self.assertEqual(self.cles("use Firebase\\JWT\\JWT;\nuse Lcobucci\\JWT\\Token;\nuse Jose\\Component\\Core\\JWK;\n"
                                   "use Firebase\\Autre;\n", ".php"), ["php-jwt", "lcobucci-jwt", "web-token"])
        self.assertEqual(self.cles("require 'jwt'\n", ".rb"), ["ruby-jwt"])

    def test_rust_un_module_du_fichier_n_est_pas_un_paquet(self):
        self.assertEqual(self.cles("mod hpke;\npub use hpke::Emetteur;\nuse rsa::{self, Cle};\n", ".rs"), ["rust-rsa"])
        self.assertEqual(self.cles("use openssl::rsa;\nuse rsa::Rsa;\n", ".rs"), ["rust-openssl"])

    def sans(self, texte, extension):
        return [(cle, numero, nom) for cle, numero, _, nom in imports.sans_import(texte.splitlines(), extension)]

    def test_php_sans_import(self):
        self.assertEqual(self.sans(
            "$k = openssl_pkey_new($c);\n"
            "return \\sodium_crypto_sign_detached ($m, $s);\n"
            "$this->openssl_sign($a); Outil::openssl_sign($a);\n"
            "function openssl_sign($a) {}\n"
            "openssl_maison(1); mon_openssl_sign(1); $openssl_sign(1); App\\openssl_sign(1);\n"
            "sodium_bin2hex($x); if (openssl_sign) {}\n", ".php"),
            [("php-openssl", 1, "openssl_pkey_new"), ("php-sodium", 2, "\\sodium_crypto_sign_detached")])

    def test_ruby_sans_import(self):
        self.assertEqual(self.sans(
            "OpenSSL::PKey::RSA.new(2048)\n"
            "x = ::RbNaCl::SecretBox\n"
            "JWT.encode(a, b)\n"
            "Faraday::OpenSSL::X\nMonOpenSSL::X\nJWT.verifier\nMon::JWT.decode(a)\nOpenSSL.debug\n", ".rb"),
            [("ruby-openssl", 1, "OpenSSL"), ("rbnacl", 2, "RbNaCl"), ("ruby-jwt", 3, "JWT")])
        self.assertEqual(self.sans("OpenSSL::X; openssl_sign(a); rsa::X\n", ".cpp"), [])

    def test_rust_sans_import(self):
        self.assertEqual(self.sans("fn a(e: rsa::Error) { ::boring::x(); }\n"
                                   "crate::p256::X; mon_rsa::X; rsa::Y;\n", ".rs"),
                         [("rust-rsa", 1, "rsa"), ("rust-boring", 1, "boring"), ("rust-rsa", 2, "rsa")])
        # Un nom que le fichier donne à autre chose n'est pas le paquet.
        for debut in ("mod rsa;", "pub(crate) mod rsa {", "use openssl::rsa;", "use openssl::{\n  pkey,\n  rsa,\n};",
                      "use crate::cles as rsa;", "use autre as rsa;", "fn a() {}\n  pub mod rsa;", "use openssl::rsa::{self, Rsa};"):
            with self.subTest(debut=debut):
                self.assertNotIn("rust-rsa", [c for c, _, _ in self.sans(f"{debut}\nrsa::X;\n", ".rs")])
        for debut in ("use openssl::rsa::Rsa;", "use rsa::{self, Cle};", "use openssl::rsa as autre;"):
            with self.subTest(debut=debut):
                self.assertEqual([c for c, _, _ in self.sans(f"{debut}\nlet x = rsa::X;\n", ".rs")][-1], "rust-rsa")

    def test_sans_import_une_preuve_par_fichier(self):
        with depot({
            "a.php": "// openssl_sign($x)\n$a = 'openssl_sign($x)';\nopenssl_sign($x);\nopenssl_verify($x);\n",
            "b.rb": "require 'openssl'\nOpenSSL::PKey\n",
            "tests/c.rs": "let e = rsa::Error;\n",
        }) as racine:
            inventaire = collecte.collecter(racine)
        self.assertEqual(dict(inventaire.imports), {"php-openssl": [("a.php", 3, "code")],
                                                    "ruby-openssl": [("b.rb", 1, "code")],
                                                    "rust-rsa": [("tests/c.rs", 1, "test")]})

    def test_extension_sans_langage(self):
        self.assertEqual(self.cles("import ssl\n", ".conf"), [])

    def test_chaque_bibliotheque_a_un_module_et_une_cle_unique(self):
        self.assertEqual(len(imports.PAR_CLE), len(imports.CATALOGUE))
        for b in imports.CATALOGUE:
            with self.subTest(cle=b.cle):
                self.assertTrue(b.modules or b.sans_import)
                self.assertTrue(not b.purl or b.purl.startswith("pkg:"))

    def test_contexte_d_un_import(self):
        with depot({
            "a.py": "import ssl\n# import nacl\ns = \"\"\"\nimport oqs\n\"\"\"\n",
            "b.go": "/*\nimport \"crypto/tls\"\n*/\nimport (\n\t\"crypto/rand\"\n)\n",
            "tests/t.py": "from cryptography import x\n",
            "c.js": "const s = \"require('crypto')\";\n",
        }) as racine:
            inventaire = collecte.collecter(racine)
        self.assertEqual(dict(inventaire.imports), {
            "python-ssl": [("a.py", 1, "code")],
            "go-crypto": [("b.go", 5, "code")],
            "python-cryptography": [("tests/t.py", 1, "test")],
        })

    def test_preuves_plafonnees_total_compte(self):
        with depot({"a.py": "import ssl\n" * (collecte.PREUVES_MAX + 3)}) as racine:
            inventaire = collecte.collecter(racine)
        self.assertEqual(len(inventaire.imports["python-ssl"]), collecte.PREUVES_MAX)
        self.assertEqual(inventaire.imports_totaux["python-ssl"], collecte.PREUVES_MAX + 3)


class Appels(unittest.TestCase):
    def noms(self, extension, texte):
        return appels.noms_lies(texte.splitlines(), extension)

    def test_python(self):
        self.assertEqual(self.noms(".py", "from cryptography.hazmat.primitives.asymmetric import rsa, ec as courbes\n"
                                          "import nacl.public, hashlib, Crypto as C\nimport json\n"
                                          "from monpaquet import rsa2\n"),
                         {"rsa": "python-cryptography", "courbes": "python-cryptography", "nacl": "pynacl",
                          "C": "pycryptodome"})

    def test_go_seul_alias_et_bloc(self):
        self.assertEqual(self.noms(".go", 'import "crypto/rsa"\nimport (\n\tt "crypto/tls"\n\t"fmt"\n'
                                          '\t"golang.org/x/crypto/ssh"\n)\n"crypto/ecdh"\n'),
                         {"rsa": "go-crypto", "t": "go-crypto", "ssh": "go-x-crypto"})

    def test_javascript(self):
        self.assertEqual(self.noms(".ts", "const crypto = require('node:crypto');\n"
                                          "const { generateKeyPairSync: gen, sign } = require('crypto');\n"
                                          "import forge, * as f from 'node-forge';\n"
                                          "import { ed25519 as ed, x25519 } from '@noble/curves/ed25519';\n"
                                          "import lodash from 'lodash';\n"),
                         {"crypto": "node-crypto", "gen": "node-crypto", "sign": "node-crypto", "forge": "node-forge",
                          "f": "node-forge", "ed": "noble-curves", "x25519": "noble-curves"})

    def test_rust(self):
        self.assertEqual(self.noms(".rs", "use ring::{signature, agreement::X25519 as XX};\n"
                                          "pub use rustls::ClientConfig;\nuse serde::Serialize;\nuse ring;\n"
                                          "use ring::{aead::Aad};\nuse ring::digest::*;\n"),
                         {"ring": "ring", "signature": "ring", "XX": "ring", "rustls": "rustls",
                          "ClientConfig": "rustls", "Aad": "ring"})

    def test_java_php_ruby_et_c(self):
        self.assertEqual(self.noms(".java", "import java.security.KeyPairGenerator;\nimport javax.crypto.*;\n"
                                            "import static org.bouncycastle.util.Arrays.copy;\nimport java.util.List;\n"),
                         {"KeyPairGenerator": "java-jca", "copy": "bouncy-castle"})
        self.assertEqual(self.noms(".php", "use phpseclib3\\Crypt\\RSA;\nuse Defuse\\Crypto\\Key as Cle;\n"),
                         {"RSA": "phpseclib", "Cle": "defuse-php-encryption"})
        self.assertEqual(self.noms(".rb", "require 'openssl'\nrequire 'rbnacl'\nrequire 'json'\nrequire 'jwt'\n"),
                         {"OpenSSL": "ruby-openssl", "RbNaCl": "rbnacl", "JWT": "ruby-jwt"})
        self.assertEqual(self.noms(".c", "#include <openssl/evp.h>\n"), {})
        self.assertEqual(self.noms(".txt", "import rsa\n"), {})

    def test_csharp_les_types_de_l_espace_de_noms(self):
        noms = self.noms(".cs", "using System.Security.Cryptography;\n")
        self.assertEqual(set(noms), set(appels.TYPES_DOTNET))
        self.assertEqual(set(noms.values()), {"dotnet-crypto"})
        self.assertEqual(self.noms(".cs", "using System.Security.Cryptography.X509Certificates;\nusing Jose;\n"), {})

    def test_vb_fsharp_et_swift_les_types_visibles(self):
        for extension, ligne in ((".vb", "Imports System.Text, System.Security.Cryptography\n"),
                                 (".fs", "open System.Security.Cryptography\n")):
            self.assertEqual(set(self.noms(extension, ligne)), set(appels.TYPES_DOTNET))
        self.assertEqual(self.noms(".vb", "Imports System.Security.Cryptography.Xml\n"), {})
        for module, cle in (("CryptoKit", "apple-crypto"), ("Crypto", "swift-crypto"), ("_CryptoExtras", "swift-crypto")):
            self.assertEqual(self.noms(".swift", f"import {module}\n"), dict.fromkeys(appels.TYPES_SWIFT, cle))
        for module in ("Security", "CommonCrypto", "NIOSSL", "Foundation", "JWTKit"):
            self.assertEqual(self.noms(".swift", f"import {module}\n"), {})

    def test_appels_en_vb_fsharp_et_swift(self):
        with depot({
            "a.vb": "Imports System.Security.Cryptography\n' RSA.Create()\nDim c = \"C:\\\" : Dim k = RSA.Create(2048)\n",
            "b.fs": "open System.Security.Cryptography\nlet f = (*) 2 3\nlet h = SHA1.Create()\n(* MD5.Create() *)\n",
            "c.swift": "import CryptoKit\nlet a = P256.Signing.PrivateKey()\nlet b = Curve25519.Signing.PrivateKey()\n"
                       "let c = Curve25519.KeyAgreement.PrivateKey()\nlet d = P384.KeyAgreement.PrivateKey()\n"
                       "let e = try MLKEM768.PrivateKey()\nlet f = Insecure.MD5.hash(data: x)\n"
                       "let g = XWingMLKEM768X25519.PrivateKey()\n",
        }) as racine:
            inventaire = collecte.collecter(racine)
        self.assertEqual(dict(inventaire.appels), {
            ("rsa", "dotnet-crypto"): 1, ("sha-1", "dotnet-crypto"): 1, ("ecdsa", "apple-crypto"): 1,
            ("ed25519", "apple-crypto"): 1, ("x25519", "apple-crypto"): 1, ("ecdh", "apple-crypto"): 1,
            ("ml-kem", "apple-crypto"): 1, ("md5", "apple-crypto"): 1, ("x-wing", "apple-crypto"): 1})
        self.assertEqual(dict(inventaire.par_contexte)[("rsa", "commentaire")], 1)
        self.assertEqual(dict(inventaire.par_contexte)[("rsa", "code")], 1)
        self.assertEqual(dict(inventaire.par_contexte)[("md5", "commentaire")], 1)

    def test_appels_sans_import(self):
        with depot({
            "a.cs": "using System.Security.Cryptography;\nvar k = RSA.Create(2048);\nvar m = new MD5CryptoServiceProvider();\n",
            "b.cs": "var k = RSA.Create(2048);\n",
            "c.php": "$k = \\openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]);\nsodium_crypto_sign_detached($a);\n",
            "d.rb": "k = OpenSSL::PKey::RSA.new(2048)\n",
            "e.rs": "fn a() -> Result<rsa::RsaPrivateKey, E> {}\n",
        }) as racine:
            inventaire = collecte.collecter(racine)
        self.assertEqual(dict(inventaire.appels), {
            ("rsa", "dotnet-crypto"): 1, ("md5", "dotnet-crypto"): 1, ("rsa", "php-openssl"): 1,
            ("ed25519", "php-sodium"): 1, ("rsa", "ruby-openssl"): 1, ("rsa", "rust-rsa"): 1})

    def test_un_appel_est_un_nom_lie_suivi_d_un_point_d_un_double_deux_points_ou_d_une_parenthese(self):
        noms = {"rsa": "a", "Cipher": "b", "ring": "c", "RSA": "d", "gen": "e"}
        motif = appels.motif(noms)
        tout = lambda p: True  # noqa: E731
        self.assertEqual(appels.dans_la_ligne("k = rsa.generate()", motif, noms, tout), {"a"})
        self.assertEqual(appels.dans_la_ligne('Cipher.getInstance("RSA") ring::x', motif, noms, tout), {"b", "c"})
        self.assertEqual(appels.dans_la_ligne("new RSA\\Key() gen ('x')", motif, noms, tout), {"d", "e"})
        self.assertEqual(appels.dans_la_ligne("rsa_x.y = myrsa.z + o.rsa.k + $rsa.k + rsa = 1", motif, noms, tout),
                         set())
        self.assertEqual(appels.dans_la_ligne("rsa.x", motif, noms, lambda p: False), set())
        self.assertEqual(appels.dans_la_ligne("rsa.x", None, {}, tout), set())
        self.assertIsNone(appels.motif({}))

    def test_collecte(self):
        with depot({
            "a.py": "from cryptography.hazmat.primitives.asymmetric import rsa, ec as courbes\nimport hashlib\n"
                    "k = rsa.generate_private_key(65537, 2048)  # RSA\n# rsa.generate RSA\nx = 'rsa.y RSA'\n"
                    "c = courbes.ECDSA(h)\nd = courbes.ECDSA(h)\ne = courbes.generate()  # ECDSA\n",
            "doc.py": 'import ssl\n"""\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n"""\nk = rsa.generate(RSA)\n',
            "b.go": 'package b\n\nimport (\n\tt "crypto/tls"\n\t"crypto/mlkem"\n)\n\nvar c = t.X25519MLKEM768\n'
                    "k, _ := mlkem.GenerateKey768()\n",
            "C.java": 'import java.security.KeyPairGenerator;\nimport javax.crypto.*;\n'
                      'class C { void f() { KeyPairGenerator.getInstance("RSA"); Cipher.getInstance("RSA"); } }\n',
            "l.rs": "use ring::{signature, agreement::X25519 as XX};\nlet a = ring::agreement::X25519;\n",
            "sans.py": "import json\nk = rsa.generate()\n",
            "c.py": "# from cryptography import rsa\nk = rsa.generate(RSA)\n",
            "tests/t.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate()\n",
        }) as racine:
            inventaire = collecte.collecter(racine)
        self.assertEqual(dict(inventaire.appels), {
            ("rsa", "python-cryptography"): 2, ("ecdsa", "python-cryptography"): 2,
            ("x25519mlkem768", "go-crypto"): 1, ("ml-kem", "go-crypto"): 1,
            ("rsa", "java-jca"): 1, ("x25519", "ring"): 1})

    def test_dans_le_cbom(self):
        with depot({"a.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nimport nacl.public\n"
                            "k = rsa.generate_private_key()\nb = nacl.public.Box(RSA)\n",
                    "b.go": 'import "crypto/mlkem"\nk := mlkem.GenerateKey768()\n'}) as racine:
            inventaire = collecte.collecter(racine)
        cbom = cyclonedx.document(inventaire)
        self.assertEqual(cbom["dependencies"], [
            {"ref": "import/go-crypto", "provides": ["crypto/algorithme/ml-kem"]},
            {"ref": "import/pynacl", "provides": ["crypto/algorithme/rsa"]},
            {"ref": "import/python-cryptography", "provides": ["crypto/algorithme/rsa"]}])
        rsa = next(c for c in cbom["components"] if c["bom-ref"] == "crypto/algorithme/rsa")
        self.assertEqual(rsa["properties"][-2:], [{"name": "vigie:appels:pynacl", "value": "1"},
                                                  {"name": "vigie:appels:python-cryptography", "value": "1"}])
        try:
            from cyclonedx.schema import SchemaVersion
            from cyclonedx.validation.json import JsonStrictValidator
        except ImportError:
            if os.environ.get("VIGIE_SCHEMA_OBLIGATOIRE"):
                raise
            return
        self.assertIsNone(JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(cbom)))
        self.assertNotIn("dependencies", cyclonedx.document(collecte.Inventaire()))
        resume = cli.resume(inventaire)
        self.assertIn("Algorithmes appelés à travers une bibliothèque : ML-KEM par Bibliothèque standard de Go (crypto) "
                      "(1), RSA par PyNaCl (libsodium) (1), RSA par cryptography (Python) (1)", resume)
        self.assertIn("Algorithmes appelés à travers une bibliothèque : aucun", cli.resume(collecte.Inventaire()))


class Certificats(unittest.TestCase):
    def lire(self, nom, **options):
        return certificats.dans_le_fichier((DONNEES / nom).read_bytes(), **options)

    def test_certificats_faits_par_openssl(self):
        # Valeurs attendues : sortie de « openssl x509 -text » sur les mêmes fichiers.
        self.assertEqual(self.lire("rsa2048-sha256.pem")[0], [
            {"cle": "1.2.840.113549.1.1.1", "parametre": "", "taille": 2048, "signature": "1.2.840.113549.1.1.11"}])
        self.assertEqual(self.lire("rsa1024-sha1.pem")[0][0]["taille"], 1024)
        self.assertEqual(self.lire("rsa1024-sha1.pem")[0][0]["signature"], "1.2.840.113549.1.1.5")
        self.assertEqual(self.lire("ec-p256.pem")[0], [
            {"cle": "1.2.840.10045.2.1", "parametre": "1.2.840.10045.3.1.7", "taille": 0,
             "signature": "1.2.840.10045.4.3.2"}])
        self.assertEqual(self.lire("ed25519.pem")[0][0]["cle"], "1.3.101.112")
        self.assertEqual(self.lire("ec-p256.der", der_brut=True)[0], self.lire("ec-p256.pem")[0])

    def test_der_brut_seulement_si_permis(self):
        self.assertEqual(self.lire("ec-p256.der"), ([], 0, False))

    def test_ml_dsa_construit(self):
        # OID du NIST id-ml-dsa-65 (2.16.840.1.101.3.4.3.18) pour la clé et la signature.
        oid = bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12])
        infos = certificats.lire_certificat(certificat_construit(oid, oid, bytes(1952)))
        self.assertEqual(infos, {"cle": "2.16.840.1.101.3.4.3.18", "parametre": "", "taille": 0,
                                 "signature": "2.16.840.1.101.3.4.3.18"})
        self.assertEqual(algorithmes.selon_oid(infos["cle"]), ("ml-dsa", "ML-DSA-65"))

    def test_taille_rsa_au_bit_pres(self):
        rsa = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01])
        sha256_rsa = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B])
        cle = tlv(0x30, tlv(0x02, b"\x00\x01" + bytes(128)) + tlv(0x02, b"\x01\x00\x01"))  # module de 1025 bits
        infos = certificats.lire_certificat(certificat_construit(rsa, sha256_rsa, cle))
        self.assertEqual((infos["cle"], infos["taille"]), ("1.2.840.113549.1.1.1", 1025))

    def test_cle_privee_signalee_et_certificat_tronque(self):
        cle = b"-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"
        tronque = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
        self.assertEqual(certificats.dans_le_fichier(cle + tronque), ([], 1, True))

    def test_oid_connus(self):
        self.assertEqual(algorithmes.selon_oid("1.2.840.113549.1.1.11"), ("rsa", ""))
        self.assertEqual(algorithmes.selon_oid("2.16.840.1.101.3.4.4.2"), ("ml-kem", "ML-KEM-768"))
        self.assertEqual(algorithmes.selon_oid("2.16.840.1.101.3.4.3.31"), ("slh-dsa", ""))
        self.assertEqual(algorithmes.selon_oid("2.16.840.1.101.3.4.3.32"), (None, ""))  # HashML-DSA : pas reconnu
        self.assertEqual(algorithmes.selon_oid("1.3.101.110"), ("x25519", ""))


NGINX = """server {
  listen 443 ssl;
  ssl_protocols TLSv1.2 TLSv1.3; # TLSv1 retiré
  ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:!RC4:!aNULL';
  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
  ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;
  # ssl_protocols SSLv3;
}
"""
APACHE = """<VirtualHost *:443>
SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1
SSLCipherSuite HIGH:!aNULL:!MD5
SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384
SSLOpenSSLConfCmd Groups X25519:secp384r1
</VirtualHost>
"""
OPENSSL_CNF = """[system_default_sect]
MinProtocol = TLSv1.2
CipherString = DEFAULT@SECLEVEL=2
Groups = X25519MLKEM768:X25519
; Groups = rien
"""
JAVA_SECURITY = """# jdk.tls.disabledAlgorithms=rien, \\
jdk.tls.namedGroups=ffdhe2048
jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, RC4, DES, \\
    MD5withRSA, DH keySize < 1024
jdk.tls.namedGroups=x25519, secp256r1
"""


PIEGES = {
    "certificat plein de lignes vides": ("a.pem", "-----BEGIN CERTIFICATE-----" + "\n" * 60_000),
    "noms d'algorithmes à la suite": ("a.js", "md5 " * 30_000),
    "symboles Ruby à la suite": ("a.rb", ":md5 " * 40_000),
    "lignes vides en Rust": ("a.rs", "\n" * 60_000 + "rsa::x"),
    "« use » jamais terminés": ("b.rs", "use a\n" * 60_000 + "rsa::x"),
    "« pub( » jamais fermés": ("c.rs", "pub(\n" * 60_000 + "rsa::x"),
    "import suivi d'espaces": ("b.js", "import crypto from 'crypto'\nimport " + " " * 40_000 + "md5"),
    "accolades jamais fermées": ("c.js", "import crypto from 'crypto'\n" + "const {" * 40_000 + "md5"),
}


class FichiersPieges(unittest.TestCase):
    """Le collecteur lit du code qu'il ne connaît pas : aucun fichier ne doit l'occuper longtemps.

    Chaque texte ci-dessous demandait de plusieurs secondes à plusieurs minutes avant la 0.6.2, et quatre
    fois plus à chaque doublement de sa taille. Il se lit maintenant en une fraction de seconde."""

    def test_aucun_fichier_ne_retient_le_collecteur(self):
        for cas, (nom, texte) in PIEGES.items():
            with self.subTest(cas), depot({nom: texte}) as racine:
                depart = time.process_time()
                collecte.collecter(racine)
                self.assertLess(time.process_time() - depart, 2)

    def test_un_certificat_au_base64_tronque_est_compte_illisible(self):
        enveloppe = b"-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n"
        bon = (DONNEES / "ec-p256.pem").read_bytes()
        lus, illisibles, _ = certificats.dans_le_fichier(enveloppe % b"AAAAA" + bon)
        self.assertEqual((len(lus), illisibles), (1, 1))

    def test_un_verrou_trop_imbrique_est_illisible(self):
        with depot({"package-lock.json": '{"packages":' + "[" * 200_000}) as racine:
            self.assertEqual(collecte.collecter(racine).illisibles, [("package-lock.json", "illisible (RecursionError)")])

    def test_un_use_apres_un_module_reste_lu(self):
        self.assertEqual(imports.noms_rust_du_fichier("\n\n  pub(crate) mod rsa;\n\tuse openssl::{\n  aes,\n};\nuse x"),
                         {"rsa", "openssl", "aes"} - {"openssl"})


class Tls(unittest.TestCase):
    def un(self, relatif, texte):
        reglages = tls.dans_le_fichier(relatif, texte)
        self.assertEqual(len(reglages), 1)
        return reglages[0]

    def test_nginx(self):
        r = self.un("deploy/nginx.conf", NGINX)
        self.assertEqual((r.source, r.fichier, r.lignes), ("nginx", "deploy/nginx.conf", [3, 4, 5, 6]))
        self.assertEqual(r.versions, ["TLSv1.2", "TLSv1.3"])
        self.assertEqual((r.versions_refusees, r.toutes_versions), ([], False))
        self.assertEqual(r.suites, ["ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384",
                                    "TLS_AES_128_GCM_SHA256"])
        self.assertEqual(r.exclus, ["RC4", "aNULL"])
        self.assertEqual(r.groupes, ["X25519MLKEM768", "X25519", "prime256v1"])

    def test_nginx_sur_plusieurs_lignes_et_auto(self):
        r = self.un("conf.d/site", "ssl_protocols\n   TLSv1.3;\nssl_ecdh_curve auto;\nssl_conf_command MinProtocol TLSv1.2;\n")
        self.assertEqual((r.versions, r.lignes, r.groupes), (["TLSv1.3", "TLSv1.2"], [1, 3, 4], []))

    def test_nginx_apres_un_bloc_ou_son_ouverture(self):
        """Une instruction qui suit « { » ou « } » sans « ; » entre les deux reste lue (0.3.1)."""
        r = self.un("site.conf", "server {\n  ssl_protocols TLSv1 TLSv1.3;\n  location / { proxy_pass http://a; }\n"
                                 "  ssl_ciphers AES128-SHA;\n  location /b {\n  }\n  ssl_ecdh_curve X25519;\n}\n")
        self.assertEqual((r.versions, r.suites, r.groupes, r.lignes),
                         (["TLSv1", "TLSv1.3"], ["AES128-SHA"], ["X25519"], [2, 4, 7]))
        r = self.un("a.conf", "server { ssl_protocols TLSv1.2; }\n")
        self.assertEqual((r.versions, r.lignes), (["TLSv1.2"], [1]))

    def test_apache(self):
        r = self.un("apache/site.conf", APACHE)
        self.assertEqual((r.source, r.lignes), ("apache", [2, 3, 4, 5]))
        self.assertEqual((r.versions, r.versions_refusees, r.toutes_versions),
                         ([], ["SSLv3", "TLSv1", "TLSv1.1"], True))
        self.assertEqual((r.suites, r.exclus), (["HIGH", "TLS_AES_256_GCM_SHA384"], ["aNULL", "MD5"]))
        self.assertEqual(r.groupes, ["X25519", "secp384r1"])

    def test_apache_versions_explicites(self):
        r = self.un("httpd.conf", "SSLProtocol TLSv1.2 +TLSv1.3 -all\nSSLCipherSuite -3DES:+AESGCM\n")
        self.assertEqual((r.versions, r.toutes_versions), (["TLSv1.2", "TLSv1.3"], False))
        self.assertEqual((r.suites, r.exclus), (["AESGCM"], ["3DES"]))

    def test_openssl_cnf(self):
        r = self.un("etc/openssl.cnf", OPENSSL_CNF)
        self.assertEqual((r.source, r.lignes, r.versions), ("openssl", [2, 3, 4], ["TLSv1.2", "TLSv1.3"]))
        self.assertEqual(r.versions_refusees, ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"])
        self.assertEqual((r.suites, r.groupes), (["DEFAULT@SECLEVEL=2"], ["X25519MLKEM768", "X25519"]))

    def test_openssl_bornes(self):
        r = self.un("o.cnf", "MinProtocol = TLSv1\nMaxProtocol = TLSv1.2\nMinProtocol = DTLSv1.2\n")
        self.assertEqual((r.versions, r.lignes), (["TLSv1", "TLSv1.1", "TLSv1.2"], [1, 2]))
        self.assertEqual(r.versions_refusees, ["SSLv2", "SSLv3", "TLSv1.3"])
        self.assertEqual(self.un("o.cnf", "Curves = P-256:P-384\n").groupes, ["P-256", "P-384"])
        seul_max = self.un("o.cnf", "MaxProtocol = TLSv1.1\n")
        self.assertEqual((seul_max.versions, seul_max.versions_refusees), ([], ["TLSv1.2", "TLSv1.3"]))

    def test_java_security(self):
        r = self.un("conf/security/java.security", JAVA_SECURITY)
        # Le « \\ » d'un commentaire ne continue pas la ligne : la ligne 2 est lue.
        self.assertEqual((r.source, r.lignes), ("java", [2, 3, 5]))
        self.assertEqual(r.versions_refusees, ["SSLv3", "TLSv1", "TLSv1.1"])
        self.assertEqual(r.exclus, ["RC4", "DES", "MD5withRSA", "DH keySize < 1024"])
        self.assertEqual((r.versions, r.groupes), ([], ["ffdhe2048", "x25519", "secp256r1"]))

    def test_rien_sans_directive(self):
        self.assertEqual(tls.dans_le_fichier("app.conf", "listen 80;\nServerName x\n"), [])
        self.assertEqual(tls.dans_le_fichier("o.cnf", "ssl_protocols TLSv1;\n"), [])

    def test_commentaire_seulement_en_debut_de_mot(self):
        self.assertEqual(tls._sans_commentaire("a#b # c"), "a#b ")
        self.assertEqual(tls._sans_commentaire("# tout"), "")

    def test_fichiers_lus(self):
        for relatif, lu in (("nginx.conf", True), ("a/NGINX.CONF", True), ("x/ssl.cnf", True),
                            ("jre/java.security", True), ("sites-enabled/default", True),
                            ("etc/nginx/vigie", True), ("conf.d/app.py", False), ("src/default", False),
                            ("README", False),
                            ("a/b.py", False)):
            with self.subTest(relatif=relatif):
                self.assertEqual(tls.candidat(relatif), lu)

    def test_version(self):
        self.assertEqual([tls.version(v) for v in ("tlsv1.0", "TLSV1.3", "SSLv3", "TLSv2", "all")],
                         ["TLSv1", "TLSv1.3", "SSLv3", None, None])


class Collecte(unittest.TestCase):
    def test_releve_un_depot(self):
        with depot({
            "src/tls.go": "package tls\n\nimport \"crypto/rsa\"\n// rien\nvar c = tls.X25519MLKEM768\n",
            "requirements.txt": "cryptography==44.0.1\n",
            "certs/serveur.pem": (DONNEES / "rsa1024-sha1.pem").read_bytes(),
            "certs/serveur.key": b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
            "node_modules/x/index.js": "crypto.createHash('md5')\n",
            "README.md": "RSA, MD5\n",
        }) as racine:
            inventaire = collecte.collecter(racine)
        self.assertEqual(dict(inventaire.usages), {"rsa": [("src/tls.go", 3, "chaine")],
                                                   "x25519mlkem768": [("src/tls.go", 5, "code")]})
        self.assertEqual(purls(inventaire.composants), ["pkg:pypi/cryptography@44.0.1"])
        self.assertEqual([f for f, _ in inventaire.certificats], ["certs/serveur.pem"])
        self.assertEqual(inventaire.cles_privees, ["certs/serveur.key"])

    def test_ne_suit_pas_les_liens_et_saute_les_gros_fichiers(self):
        with depot({"dehors/secret.py": "rsa.\n"}) as ailleurs, depot({"a.py": "md5\n"}) as racine:
            os.symlink(os.path.join(ailleurs, "dehors"), os.path.join(racine, "lien"))
            os.symlink(os.path.join(ailleurs, "dehors", "secret.py"), os.path.join(racine, "b.py"))
            pathlib.Path(racine, "gros.py").write_text("md5\n" * (parcours.TAILLE_LUE_MAX // 4 + 1))
            inventaire = collecte.collecter(racine)
        self.assertEqual(dict(inventaire.usages), {"md5": [("a.py", 1, "code")]})
        self.assertEqual(inventaire.illisibles, [("gros.py", "trop lourd")])

    def test_der_brut_lu_dans_un_cer_jamais_dans_un_key(self):
        der = (DONNEES / "ec-p256.der").read_bytes()
        with depot({"a.cer": der, "b.key": der}) as racine:
            inventaire = collecte.collecter(racine)
        self.assertEqual([f for f, _ in inventaire.certificats], ["a.cer"])

    def test_generate_key_pair_rattache_a_node(self):
        with depot({"a.ts": "import { generateKeyPairSync } from 'crypto';\n"
                            "const k = generateKeyPairSync('rsa', { modulusLength: 2048 });\n"}) as racine:
            inventaire = collecte.collecter(racine)
        self.assertEqual(dict(inventaire.usages), {"rsa": [("a.ts", 2, "chaine")]})
        self.assertEqual(dict(inventaire.appels), {("rsa", "node-crypto"): 1})

    def test_magasin_de_cles_signale_jamais_ouvert(self):
        pem = (DONNEES / "ec-p256.pem").read_bytes()    # lisible : s'il était ouvert, il serait compté
        with depot({"a.p12": pem, "b/C.PFX": pem, **{f"c/x.{e}": pem for e in (
                "jks", "jceks", "bks", "bcfks", "keystore", "truststore")}}) as racine:
            inventaire = collecte.collecter(racine)
        self.assertEqual(inventaire.magasins, ["a.p12", "b/C.PFX", "c/x.bcfks", "c/x.bks", "c/x.jceks", "c/x.jks",
                                               "c/x.keystore", "c/x.truststore"])
        self.assertEqual((inventaire.certificats, inventaire.cles_privees, inventaire.illisibles), ([], [], []))
        self.assertIn("magasin de clés dans le dépôt : b/C.PFX. Il n'a pas été ouvert", cli.resume(inventaire))
        self.assertNotIn("a.p12", json.dumps(cyclonedx.document(inventaire)))

    def test_le_plafond_vaut_par_contexte(self):
        """Des dizaines de mentions en commentaire ne cachent pas l'usage dans le code."""
        with depot({"a.py": "# md5\n" * (collecte.PREUVES_MAX + 3) + "hashlib.md5(x)\n"}) as racine:
            inventaire = collecte.collecter(racine)
        self.assertIn(("a.py", collecte.PREUVES_MAX + 4, "code"), inventaire.usages["md5"])
        self.assertEqual(len(inventaire.usages["md5"]), collecte.PREUVES_MAX + 1)

    def test_preuves_plafonnees_total_compte(self):
        with depot({"a.py": "md5\n" * (collecte.PREUVES_MAX + 7)}) as racine:
            inventaire = collecte.collecter(racine)
        self.assertEqual(len(inventaire.usages["md5"]), collecte.PREUVES_MAX)
        self.assertEqual(inventaire.totaux["md5"], collecte.PREUVES_MAX + 7)

    def test_dependances_python_sans_version_exacte(self):
        with depot({"requirements.txt": "cryptography>=2.5,<49\ndjango\nrequests>=2\n", "requirements-dev.txt": "cryptography>=40\n",
                    "requirements-installe.txt": "requests==2.32.3\n"}) as racine:
            inventaire = collecte.collecter(racine)
        elements = {e["name"]: e for e in cyclonedx.document(inventaire)["components"]}
        self.assertEqual(elements["cryptography"], {
            "type": "library", "bom-ref": "pkg:pypi/cryptography", "name": "cryptography", "purl": "pkg:pypi/cryptography",
            "evidence": {"occurrences": [{"location": "requirements-dev.txt"}, {"location": "requirements.txt"}]},
            "properties": [{"name": "vigie:exigence", "value": ">=2.5,<49"}, {"name": "vigie:exigence", "value": ">=40"}]})
        self.assertNotIn("properties", elements["django"])
        self.assertEqual(elements["requests"]["version"], "2.32.3")
        resume = cli.resume(inventaire)
        self.assertIn("  Python : 2 sans version exacte (ex. cryptography", resume)
        self.assertNotIn("Maven", resume)

    def test_dependances_maven_et_non_lues(self):
        with depot({"pom.xml": pom("<artifactId>a</artifactId><dependencies>" + dependance("g", "avec", "1") + dependance("g", "sans")
                                   + "</dependencies>"),
                    "casse/pom.xml": "<project>", "app/build.gradle": "implementation 'a:b:1'\n", "ios/Package.resolved": "{}",
                    "tests/x/build.gradle": "implementation 'a:b:1'\n", "go.mod": "module m\ngo 1.24\n"}) as racine:
            inventaire = collecte.collecter(racine)
        self.assertEqual(purls(inventaire.composants), ["pkg:golang/stdlib@1.24", "pkg:maven/g/avec@1", "pkg:maven/g/sans"])
        self.assertEqual(inventaire.illisibles, [("casse/pom.xml", "XML illisible")])
        self.assertEqual(inventaire.non_lus, [("app/build.gradle", "build.gradle"), ("ios/Package.resolved", "Package.resolved")])
        resume = cli.resume(inventaire)
        self.assertIn("Dépendances : 3\n  Maven : seules les dépendances directes", resume)
        self.assertIn("  Maven : 1 sans version, car le dépôt ne la donne pas (ex. pkg:maven/g/sans)", resume)
        self.assertNotIn("Python :", resume)
        self.assertIn("  Attention, dépendances non lues : 1 build.gradle sans fichier de verrouillage (ex. app/build.gradle)", resume)
        self.assertIn("  Attention, dépendances non lues : 1 Package.resolved (ex. ios/Package.resolved)", resume)
        cbom = cyclonedx.document(inventaire)
        self.assertEqual(cbom["metadata"]["properties"], [
            {"name": "vigie:dependances-non-lues:Package.resolved", "value": "1"},
            {"name": "vigie:dependances-non-lues:build.gradle", "value": "1"}])
        self.assertNotIn("version", next(c for c in cbom["components"] if c["name"] == "sans"))
        self.assertNotIn("properties", cyclonedx.document(collecte.Inventaire())["metadata"])
        self.assertNotIn("Maven", cli.resume(collecte.Inventaire()))
        valide_au_schema(self, cbom)

    def test_verrou_illisible_signale(self):
        with depot({"package-lock.json": "{pas du json", "Cargo.lock": "[[package]\n"}) as racine:
            inventaire = collecte.collecter(racine)
        self.assertEqual(inventaire.illisibles, [("Cargo.lock", "illisible (TOMLDecodeError)"),
                                                 ("package-lock.json", "illisible (JSONDecodeError)")])


class Document(unittest.TestCase):
    def setUp(self):
        self.racine = depot({
            "src/a.py": "KEY = 'jeton-tres-secret'; rsa.encrypt(KEY)  # RSA\nk = mlkem.generate()\n",
            "src/b.go": "package b\n\nimport (\n\t\"crypto/tls\"\n\t\"golang.org/x/crypto/ssh\"\n)\n",
            "src/b_test.go": "package b\n\nimport \"crypto/tls\"\n",
            "go.mod": "module m\ngo 1.24\n",
            "certs/c.pem": (DONNEES / "rsa1024-sha1.pem").read_bytes(),
            "certs/ec.pem": (DONNEES / "ec-p256.pem").read_bytes(),
        })
        inventaire = collecte.collecter(self.racine.name)
        self.cbom = cyclonedx.document(inventaire, "Produit", "2.1", "2026-12-18T10:00:00Z",
                                       "00000000-0000-4000-8000-000000000000")

    def tearDown(self):
        self.racine.cleanup()

    def bien(self, ref):
        return next(c for c in self.cbom["components"] if c["bom-ref"] == ref)

    def test_aucun_code_dans_le_cbom(self):
        self.assertNotIn("jeton-tres-secret", json.dumps(self.cbom))

    def test_contenu(self):
        self.assertEqual(self.cbom["metadata"]["component"], {"type": "application", "bom-ref": "produit",
                                                              "name": "Produit", "version": "2.1"})
        self.assertEqual(self.bien("pkg:golang/stdlib@1.24")["evidence"], {"occurrences": [{"location": "go.mod"}]})
        self.assertEqual(self.bien("import/go-crypto"), {
            "type": "library", "bom-ref": "import/go-crypto", "name": "Bibliothèque standard de Go (crypto)",
            "evidence": {"occurrences": [{"location": "src/b.go", "line": 4, "additionalContext": "code"},
                                         {"location": "src/b_test.go", "line": 3, "additionalContext": "test"}]},
            "properties": [{"name": "vigie:preuve", "value": "import"},
                           {"name": "vigie:imports", "value": "2"},
                           {"name": "vigie:imports:code", "value": "1"},
                           {"name": "vigie:imports:test", "value": "1"}]})
        self.assertEqual(self.bien("import/go-x-crypto")["purl"], "pkg:golang/golang.org/x/crypto")
        rsa = self.bien("crypto/algorithme/rsa")
        self.assertEqual(rsa["cryptoProperties"], {"assetType": "algorithm", "oid": "1.2.840.113549.1.1.1",
                                                   "algorithmProperties": {"primitive": "pke",
                                                                           "nistQuantumSecurityLevel": 0}})
        self.assertEqual(rsa["evidence"]["occurrences"],
                         [{"location": "src/a.py", "line": 1, "additionalContext": "code"},
                          {"location": "certs/c.pem", "additionalContext": "certificat"}])
        self.assertEqual(rsa["properties"], [{"name": "vigie:famille", "value": "vulnerable"},
                                             {"name": "vigie:occurrences", "value": "2"},
                                             {"name": "vigie:occurrences:certificat", "value": "1"},
                                             {"name": "vigie:occurrences:code", "value": "1"}])
        # Le niveau d'un algorithme post-quantique dépend de ses paramètres : il n'est pas inventé.
        self.assertEqual(self.bien("crypto/algorithme/ml-kem")["cryptoProperties"]["algorithmProperties"],
                         {"primitive": "kem"})
        self.assertEqual(self.bien("crypto/algorithme/sha-1")["evidence"]["occurrences"],
                         [{"location": "certs/c.pem", "additionalContext": "certificat"}])
        cle = self.bien("crypto/cle-publique/1")
        self.assertEqual(cle["name"], "Clé publique RSA")
        self.assertEqual(cle["cryptoProperties"]["relatedCryptoMaterialProperties"],
                         {"type": "public-key", "algorithmRef": "crypto/algorithme/rsa", "size": 1024})
        self.assertEqual(self.bien("crypto/cle-publique/2")["name"], "Clé publique ECDSA P-256")
        self.assertEqual(self.bien("crypto/certificat/2")["cryptoProperties"]["certificateProperties"], {
            "certificateFormat": "X.509", "signatureAlgorithmRef": "crypto/algorithme/ecdsa",
            "subjectPublicKeyRef": "crypto/cle-publique/2"})

    def test_oid_inconnu(self):
        inventaire = collecte.Inventaire()
        inventaire.certificats.append(("x.pem", {"cle": "1.2.3.4", "parametre": "", "taille": 0, "signature": "1.2.3.4"}))
        bien = next(c for c in cyclonedx.document(inventaire)["components"] if c["bom-ref"] == "crypto/algorithme/oid-1.2.3.4")
        self.assertEqual((bien["name"], bien["cryptoProperties"]["oid"]), ("Algorithme 1.2.3.4", "1.2.3.4"))

    def test_conforme_au_schema_cyclonedx_1_6(self):
        valide_au_schema(self, self.cbom)


class DocumentTls(unittest.TestCase):
    def setUp(self):
        self.racine = depot({"deploy/nginx.conf": NGINX, "apache/site.conf": APACHE,
                             "sites-enabled/default": "ssl_protocols TLSv1.3;\n",
                             "jre/java.security": JAVA_SECURITY, "etc/openssl.cnf": OPENSSL_CNF,
                             "src/default": "ssl_protocols TLSv1;\n", "src/app.py": "ssl_protocols TLSv1;\n"})
        self.inventaire = collecte.collecter(self.racine.name)
        self.cbom = cyclonedx.document(self.inventaire, "P", "", "", "00000000-0000-4000-8000-000000000000")

    def tearDown(self):
        self.racine.cleanup()

    def protocoles(self):
        return [c for c in self.cbom["components"] if c["bom-ref"].startswith("crypto/tls/")]

    def test_collecte(self):
        self.assertEqual([(r.source, r.fichier) for r in self.inventaire.tls],
                         [("apache", "apache/site.conf"), ("nginx", "deploy/nginx.conf"),
                          ("openssl", "etc/openssl.cnf"), ("java", "jre/java.security"),
                          ("nginx", "sites-enabled/default")])
        # Un .conf reste lu pour ses algorithmes.
        self.assertEqual(self.inventaire.par_contexte[("x25519mlkem768", "configuration")], 2)

    def test_biens_protocol(self):
        nginx = self.protocoles()[1]
        self.assertEqual(nginx, {
            "type": "cryptographic-asset", "bom-ref": "crypto/tls/2", "name": "Configuration TLS (nginx)",
            "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                "type": "tls",
                "cipherSuites": [{"name": "ECDHE-ECDSA-AES128-GCM-SHA256"}, {"name": "ECDHE-RSA-AES256-GCM-SHA384"},
                                 {"name": "TLS_AES_128_GCM_SHA256"}],
                "cryptoRefArray": ["crypto/algorithme/ec", "crypto/algorithme/x25519", "crypto/algorithme/x25519mlkem768"]}},
            "evidence": {"occurrences": [{"location": "deploy/nginx.conf", "line": n,
                                          "additionalContext": "configuration"} for n in (3, 4, 5, 6)]},
            "properties": [{"name": "vigie:preuve", "value": "configuration"},
                           {"name": "vigie:tls:source", "value": "nginx"},
                           {"name": "vigie:tls:versions", "value": "TLSv1.2,TLSv1.3"},
                           {"name": "vigie:tls:groupes", "value": "X25519MLKEM768,X25519,prime256v1"},
                           {"name": "vigie:tls:exclus", "value": "RC4,aNULL"}]})
        apache = self.protocoles()[0]
        self.assertEqual({p["name"]: p["value"] for p in apache["properties"]}["vigie:tls:toutes-versions"], "oui")
        self.assertEqual({p["name"]: p["value"] for p in apache["properties"]}["vigie:tls:versions-refusees"],
                         "SSLv3,TLSv1,TLSv1.1")
        self.assertNotIn("version", apache["cryptoProperties"]["protocolProperties"])
        # Une seule version écrite : elle va dans protocolProperties.version.
        self.assertEqual(self.protocoles()[4]["cryptoProperties"]["protocolProperties"], {"type": "tls", "version": "1.3"})
        # Un groupe renvoie à un algorithme seulement si le document le contient.
        self.assertEqual(self.protocoles()[3]["cryptoProperties"]["protocolProperties"]["cryptoRefArray"],
                         ["crypto/algorithme/ec", "crypto/algorithme/x25519"])
        # Toutes les versions avec une seule écrite, ou des lignes répétées.
        inventaire = collecte.Inventaire(tls=[tls.Reglage("apache", "a.conf", [2, 2, 1], versions=["TLSv1.3"],
                                                          toutes_versions=True)])
        bien = cyclonedx.document(inventaire)["components"][0]
        self.assertEqual(bien["cryptoProperties"]["protocolProperties"], {"type": "tls"})
        self.assertEqual([o["line"] for o in bien["evidence"]["occurrences"]], [1, 2])
        with depot({"jre/java.security": JAVA_SECURITY}) as seul:
            cbom = cyclonedx.document(collecte.collecter(seul))
        self.assertEqual(cbom["components"][0]["cryptoProperties"]["protocolProperties"], {"type": "tls"})

    def test_conforme_au_schema_cyclonedx_1_6(self):
        valide_au_schema(self, self.cbom)

    def test_resume(self):
        resume = cli.resume(self.inventaire)
        self.assertIn("Configurations TLS : 5", resume)
        self.assertIn("  Apache, apache/site.conf : versions toutes sauf SSLv3, TLSv1, TLSv1.1", resume)
        self.assertIn("  nginx, deploy/nginx.conf : versions TLSv1.2, TLSv1.3", resume)
        self.assertIn("  Java, jre/java.security : versions non écrites ; refusées : SSLv3, TLSv1, TLSv1.1", resume)
        self.assertIn("  OpenSSL, etc/openssl.cnf : versions TLSv1.2, TLSv1.3 ; refusées : SSLv2, SSLv3, TLSv1, TLSv1.1",
                      resume)
        self.assertIn("Configurations TLS : 0", cli.resume(collecte.Inventaire()))
        tout = cli.resume(collecte.Inventaire(tls=[tls.Reglage("apache", "a.conf", [1], toutes_versions=True)]))
        self.assertIn("  Apache, a.conf : versions toutes\n", tout)


class LigneDeCommande(unittest.TestCase):
    def test_ecrit_le_fichier_et_resume(self):
        with depot({"a.go": "import \"crypto/mlkem\"\nx := mlkem.GenerateKey768()\ny := md5.Sum(b)\n",
                    "k.pem": b"-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n"}) as racine:
            sortie = os.path.join(racine, "..", os.path.basename(racine) + ".cbom.json")
            erreurs = io.StringIO()
            with contextlib.redirect_stderr(erreurs):
                self.assertEqual(cli.main([racine, "--sortie", sortie, "--produit", "P"]), 0)
            cbom = json.loads(pathlib.Path(sortie).read_text())
            os.remove(sortie)
        self.assertEqual(cbom["metadata"]["component"]["name"], "P")
        self.assertRegex(cbom["metadata"]["timestamp"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        resume = erreurs.getvalue()
        self.assertIn("Post-quantiques : ML-KEM (2)", resume)
        self.assertIn("Bibliothèques crypto importées : Bibliothèque standard de Go (crypto) (1)", resume)
        self.assertIn("Déjà faibles : MD5 (1)", resume)
        self.assertIn("Vulnérables à un ordinateur quantique : aucun", resume)
        self.assertIn("clé privée dans le dépôt : k.pem", resume)


    def test_resume_sans_import(self):
        self.assertIn("Bibliothèques crypto importées : aucune", cli.resume(collecte.Inventaire()))


class SansReseau(unittest.TestCase):
    INTERDITS = frozenset({"socket", "ssl", "http", "urllib.request", "ftplib", "smtplib", "subprocess", "asyncio",
                 "requests", "httpx", "urllib3", "ctypes", "multiprocessing"})

    def test_aucun_module_reseau_ni_execution(self):
        for fichier in sorted(PAQUET.glob("*.py")):
            for noeud in ast.walk(ast.parse(fichier.read_text())):
                noms = ([a.name for a in noeud.names] if isinstance(noeud, ast.Import)
                        else [noeud.module or ""] if isinstance(noeud, ast.ImportFrom) else [])
                for nom in noms:
                    racine = nom.split(".")[0]
                    self.assertFalse(nom in self.INTERDITS or racine in self.INTERDITS - {"urllib"},
                                     f"{fichier.name} importe {nom}")
                if isinstance(noeud, ast.Call) and getattr(noeud.func, "id", "") in {"eval", "exec", "__import__"}:
                    self.fail(f"{fichier.name} appelle {noeud.func.id}")


if __name__ == "__main__":
    unittest.main()
