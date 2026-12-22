# SAM / MCP Check, un original OVIA

## OVIA Inc Studio Lab

OVIA est un studio et un laboratoire qui conçoit, construit et exploite la technologie pour tout le monde, dans tout domaine : des systèmes qui répondent, apprennent, créent, immergent, sécurisent et durent, le tout géré de bout en bout.

Ce dépôt contient le vérificateur de passerelle SAM / MCP, construit par OVIA à partir de la veille CVE : un vérificateur local et hors ligne pour Google OSS Agent Mesh (SAM, désormais google/agentmesh) face à deux vulnérabilités critiques publiées le 19 octobre 2026, avec un mode version et un mode d'audit de configuration, qui imprime un rapport noté avec une ligne PASS ou FLAG par vérification. Rien de ce qui est fourni au vérificateur ne quitte la machine.

Ce vérificateur est la porte d'entrée gratuite. La couverture de parc sous licence, avec des versions mises à jour et un triage sur un parc complet, est la couche payante qui se trouve derrière.

## Histoire

L'infrastructure d'agents porte sa propre surface d'exposition, et les deux vulnérabilités SAM, toutes deux notées 9.3, ont atterri directement sur le rayon des opérations d'agents OVIA. La veille CVE nocturne a vérifié la paire, et le vérificateur a été construit le 19 novembre 2026 à côté du vérificateur Java4Shell : des faits de version et des fichiers de configuration locaux en entrée, des verdicts en langage clair en sortie, aucun accès réseau à aucun moment.

# Vérificateur de passerelle SAM / MCP

Un vérificateur local et hors ligne pour Google OSS Agent Mesh (SAM,
désormais google/agentmesh) face à deux vulnérabilités critiques publiées le
2026-10-19. Python 3, bibliothèque standard uniquement, aucun accès réseau.
Rien de ce qui est fourni au vérificateur ne quitte la machine.

Le vérificateur fonctionne en deux modes, séparément ou ensemble, et imprime
un rapport noté avec une ligne PASS ou FLAG par vérification, en langage
clair.

## Utilisation

Mode version, fournir une version SAM :

```bash
python3 sam_mcp_check.py --version 0.1.0-alpha.2
python3 sam_mcp_check.py --version v0.1.0-alpha.9
```

Mode d'audit de configuration, fournir un fichier local de configuration ou
de politique (JSON, ou un simple fichier clé/valeur de style YAML) :

```bash
python3 sam_mcp_check.py --config samples/wildcard-config.json
python3 sam_mcp_check.py --config samples/fail-closed-config.json
python3 sam_mcp_check.py --config path/to/policy.yaml
```

Les deux modes ensemble :

```bash
python3 sam_mcp_check.py --version 0.1.0-alpha.5 --config path/to/config.json
```

Codes de sortie : `0` quand chaque vérification réussit, `1` quand une
vérification signale un problème, `2` en cas d'erreur d'utilisation ou
d'entrée.

Exemple de sortie, mode version sur une version affectée :

```text
[FLAG] CVE-2026-102503
[FLAG] CVE-2026-103091
Recommended target: move to 0.1.0-alpha.9 or later.
Score: 0 of 2 checks passed, 2 flagged.
```

## Les deux CVE

Les deux fiches portent un score de base CVSS 4.0 de 9.3, Critique. Les avis
GitHub correspondants portent un score de base CVSS 3.1 de 9.8, Critique.
Aucune exploitation confirmée dans la nature n'apparaît au dossier ; l'entrée
CISA ADP marque l'exploitation comme preuve de concept. Aucune affirmation
d'exploitation active n'a sa place dans un rapport fondé sur le vérificateur.

### CVE-2026-102503, une entrée qui a sauté les vérifications

- Affectées : SAM 0.1.0-alpha.1 à 0.1.0-alpha.2
- Corrigée : 0.1.0-alpha.3
- Avis : GHSA-r6hp-67wp-c7jx
- Faiblesses : authentification manquante pour une fonction critique
  (CWE-306) et autorisation manquante (CWE-862)
- Détail : le serveur d'entrée `/libp2p-http` acheminait les requêtes
  directement vers les gestionnaires de services dorsaux sans vérifier un
  jeton Biscuit ni l'inscription au maillage, alors que le gestionnaire de
  flux du protocole MCP, en parallèle, appliquait les deux vérifications. Un
  pair distant non authentifié pouvait invoquer des services dorsaux
  enregistrés arbitraires, y compris des serveurs MCP adossés à des
  commandes/stdio, des points de terminaison A2A et des points de terminaison
  d'inférence.

### CVE-2026-103091, inscription ouverte, valeur par défaut générique

- Affectées : SAM 0.1.0-alpha.1 à 0.1.0-alpha.8
- Corrigée : 0.1.0-alpha.9
- Avis : GHSA-cgmg-9xf6-rrgw
- Faiblesses : autorisation manquante (CWE-862) et initialisation d'une
  ressource avec une valeur par défaut non sécurisée (CWE-1188)
- Détail : `GET /info` divulguait publiquement la configuration OIDC, et
  `POST /register` inscrivait automatiquement tout détenteur d'un jeton OIDC
  valide, sans filtrage des revendications et sans vérification de
  bannissement. La politique par défaut livrée liait ensuite
  `sam:system:authenticated` à des services et des cibles génériques, donnant
  à un attaquant inscrit un accès complet en lecture, en écriture et en
  exécution sur tous les nœuds dorsaux MCP connectés, par l'intermédiaire du
  mandataire MCP.

## Ce que le mode d'audit de configuration signale

Le mode d'audit de configuration cherche, dans un fichier local fourni, les
motifs dangereux tirés des fiches CVE :

1. **Liaison de service générique** : un mandant authentifié lié aux services
   `["*"]`.
2. **Liaison de cible générique** : un mandant authentifié lié aux cibles
   `["*"]`.
3. **Filtrage des revendications à l'inscription automatique** : inscription
   ouverte alors qu'aucun filtrage des revendications n'apparaît dans le
   fichier.
4. **Vérification de bannissement à l'inscription** : un flux d'inscription
   présent alors qu'aucune vérification de bannissement / liste de refus
   n'apparaît dans le fichier.
5. **Posture de la politique par défaut** : une politique par défaut qui se
   lit comme ouverte en cas d'échec, ou aucune déclaration de valeur par
   défaut fermée en cas d'échec.
6. **Divulgation /info non authentifiée** : un marqueur `/info` public ou non
   authentifié, ou une configuration OIDC publique.

Les clés reconnues comprennent `default_policy`, `auto_enroll`,
`claim_filter`, `ban_check`, `services`, `targets` et `oidc_info_public`, en
JSON ou dans le sous-ensemble simple de style YAML que l'analyseur prend en
charge (cartes imbriquées par indentation, scalaires, listes en ligne, listes
à tirets). Un exemple signalé et commenté se trouve dans
`samples/wildcard-config.json` ; un exemple propre et commenté se trouve dans
`samples/fail-closed-config.json`.

Un PASS ne couvre que la version et le fichier fournis. Les nœuds, fichiers
et comportements d'exécution non examinés restent non examinés, et la
correspondance de motifs sur un fichier n'est pas un sondage en direct d'un
maillage en cours d'exécution.

## Correction

- Passer chaque nœud SAM à **0.1.0-alpha.9 ou une version ultérieure**.
  Alpha.3 seule élimine CVE-2026-102503 mais laisse CVE-2026-103091 en place
  sur les versions jusqu'à alpha.8.
- Régler la politique par défaut à fermée en cas d'échec / refus. Accorder
  l'accès uniquement par des liaisons de politique explicites, avec des
  services nommés et des cibles nommées par mandant, jamais de caractères
  génériques pour `sam:system:authenticated`.
- Ajouter un filtrage des revendications à l'inscription, de sorte que seuls
  les jetons portant des revendications approuvées peuvent s'inscrire, et
  ajouter une vérification de bannissement qui s'exécute avant l'émission
  d'un justificatif.
- Exiger une authentification sur `GET /info`, ou retirer la configuration
  OIDC de la réponse.
- Relancer les analyseurs de dépendances contre le module Go SAM après la
  mise à niveau, parce que les fiches CVE sont postérieures aux correctifs de
  septembre et que les analyses antérieures n'avaient aucune entrée CVE à
  laquelle correspondre.
- Auditer les membres inscrits après une mise à niveau depuis une version
  affectée : une inscription obtenue sous le flux défectueux ne devient pas
  digne de confiance parce que le binaire a changé.

## Tests

Les tests unitaires hors ligne couvrent les plages de versions (alpha.2
signalée pour les deux CVE, alpha.5 signalée pour CVE-2026-103091 seulement,
alpha.9 et versions ultérieures propres), l'exemple de configuration
générique (signalé à chaque vérification de configuration) et l'exemple de
configuration fermée en cas d'échec (propre), en JSON et dans la forme simple
de style YAML, plus les codes de sortie de l'interface en ligne de commande :

```bash
python3 -m unittest test_sam_mcp_check -v
```

## Sources

- NVD, CVE-2026-102503 : https://nvd.nist.gov/vuln/detail/CVE-2026-102503
- NVD, CVE-2026-103091 : https://nvd.nist.gov/vuln/detail/CVE-2026-103091
- Tenable, CVE-2026-102503 : https://www.tenable.com/cve/CVE-2026-102503
- Tenable, CVE-2026-103091 : https://www.tenable.com/cve/CVE-2026-103091
- Avis GitHub GHSA-r6hp-67wp-c7jx (CVE-2026-102503) : https://github.com/google/agentmesh/security/advisories/GHSA-r6hp-67wp-c7jx
- Avis GitHub GHSA-cgmg-9xf6-rrgw (CVE-2026-103091) : https://github.com/google/agentmesh/security/advisories/GHSA-cgmg-9xf6-rrgw

Des questions ?

Licence : gratuit à exécuter et à lire. Toute personne peut télécharger, exécuter et lire cet outil, y compris au sein d'une entreprise, sans frais. La redistribution, la revente, l'hébergement en tant que service et l'intégration dans un produit payant requièrent une licence écrite d'OVIA. La couverture de parc sous licence, les versions mises à jour et le triage sur l'ensemble d'un parc sont payants. Copyright OVIA. Tous les autres droits réservés.
