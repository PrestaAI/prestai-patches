# Catalogues publiés

## catalog-0003

Troisième catalogue : il reprend le deuxième et ajoute le correctif critique de PrestaShop 9.2.2 (avis D1, lot 3) pour
les boutiques encore en 9.1.4, 9.1.5 ou 9.2.1. Numéro 3. Branche 9.2 : dernière version 9.2.2. Le correctif
`debug-tools` touche deux fichiers de `app/` : son application demande **PrestAI Core 2.36.0 ou plus** ; avec un Core
plus ancien, il est « refusé » sur sa page et le reste du catalogue est lu comme avant.

| Correctif | Avis | 9.1.4 | 9.1.5 | 9.2.1 | Source dans PrestaShop |
|---|---|---|---|---|---|
| `debug-tools` | D1 (GHSA-cw6r-fp2q-93mx, 9,8) | 3 fichiers | 3 | 3 | 8839254 (« Harden debug tools access »), de 9.2.2 ; vide le cache Symfony |

D1 (GHSA-cw6r-fp2q-93mx, critique, 9,8), « Mode débogage : profileur Symfony accessible sans connexion, fichiers et
secrets de la boutique exposés » : en mode débogage, le profileur Symfony et sa barre (`_profiler`, `_wdt`)
s'ouvraient sans connexion, sur le back-office (pare-feu `dev` sans sécurité, `app/config/admin/security.yml`) et sur
l'API d'administration (routes laissées passer par `SSLMiddlewareListener`). Un profil garde la requête entière,
jusqu'au mot de passe tapé à la connexion au back-office, et la lecture de fichiers du profileur (`_profiler/open`)
montre les fichiers de la boutique, `app/config/parameters.php` compris (accès à la base, secrets des cookies et des
jetons de l'API d'administration). Exposé seulement quand le mode débogage est actif ; de 9.0.0 à 9.2.1, corrigé en
9.2.2. Le correctif ferme l'accès sans changer les secrets : une boutique publique qui a tourné en mode débogage est à
tenir pour exposée (la note de PrestaShop 9.2.2 explique comment changer ceux de `parameters.php`).

Après le correctif, comme en 9.2.2 : le back-office renvoie le profileur vers la connexion (un employé connecté
l'ouvre toujours) ; l'API d'administration répond 403 à `_wdt`, `_profiler` et `_preview_error` et n'enregistre plus
de profil, sauf en mode débogage avec `PS_ADMIN_API_FORCE_DEBUG_SECURED` à 0, réglage de développement ; la
documentation de l'API (`api_doc`) n'est plus exemptée du HTTPS. Non repris : la barre de débogage réservée aux
employés (`DebugToolbarListener`), les routes de test, l'aide du réglage et les tests. 9.2.1 : les trois fichiers de
9.2.2. 9.1.4 et 9.1.5 : `security.yml` et `SSLMiddlewareListener.php` de 9.2.2, `app/config/admin-api/services.yml`
fusionné (les deux mêmes lignes, sans conflit). 9.0.x et 9.2.0 : l'avis est signalé, sans correctif de fichier.

Hors catalogue : Smarty 4.5.7 → 4.6.1, aussi dans 9.2.2, vient avec la montée de version.

Neuf fichiers de plus (quatre différents), chacun vérifié contre l'empreinte du fichier officiel avant d'être
remplacé ; aucun fichier créé.

## catalog-0002

Deuxième catalogue : il reprend le premier et ajoute quatre correctifs de fichiers du back-office (cinq avis : B2, B10,
B12, B14, B15, lot 2), là où une fusion propre depuis 9.2.1 existe. Numéro 2 ; Core lit toujours le dernier accepté.
Le correctif `svg-upload` touche un fichier du dossier d'administration (`{admin}/filemanager/upload.php`) : son
application par la console demande **PrestAI Core 2.35.0 ou plus** (reconnaissance du dossier d'administration en
console) ; les autres s'appliquent dès 2.27.0.

Nouveaux correctifs de fichiers (PrestaShop 9.1.5 ; la branche 9.1 n'est plus corrigée par PrestaShop, dernière
version 9.1.5) :

| Correctif | Avis | 9.1.5 | Source dans PrestaShop |
|---|---|---|---|
| `svg-upload` | B2 (GHSA-99cp-c6mm-p7h5, 8,7) | 4 fichiers | 66a5eb2, de 9.2.1 ; `{admin}/filemanager/upload.php` est le fichier du dossier d'administration |
| `order-update-right` | B10 (GHSA-mgcf-mrg4-mcxv, 4,9) | 1 | e0a193e (la part `OrderController`, le reste est dans `concurrent-orders`) ; droit lu à chaque requête, pas de cache Symfony à vider |
| `translations` | B12 (GHSA-fxq4-2mc8-99pr, 7,2), B14 (GHSA-5p6p-mx64-96jf, 7,2) | 4 | 4085f8e et 75e0d81, de 9.2.1 ; crée `src/Core/Security/PharDetector.php` |
| `debug-cookie` | B15 (GHSA-95f5-jc9c-gg3q, 7,2) | 2 | fc99e3a, de 9.2.1 |

Sans correctif de fichier : B11 (GHSA-7q68-ch46-pxmc, 7,2) et B13 (GHSA-95w6-v2wq-cv8w, 7,2), l'import d'un thème ou
d'un module écrivant hors de son dossier — corrigés par la montée de PrestaShop en 9.2.1 (à prévoir). Parade d'ici là :
l'import de thèmes et de modules réservé aux super administrateurs, jamais « depuis le web ».

Onze fichiers pour 9.1.5, tous différents ; chacun vérifié contre l'empreinte du fichier officiel avant d'être
remplacé. `translations` crée un fichier (`PharDetector.php`), supprimé par son retour arrière.

## catalog-0001

Premier catalogue, lu par PrestAI Core 2.27.0. Les 23 failles de PrestaShop 9.0.0 à 9.2.0 corrigées par 9.1.5
(5, en août) et 9.2.1 (18, en novembre), les deux modules natifs corrigés avec 9.2.1, et la faille plus ancienne du
module correctif `pshotfix_ghsaw9f3qc75qgx9` (corrigée en 9.1.1). Branche 9.1 : plus corrigée par PrestaShop (dernière
version 9.1.5) ; branche 9.2 : corrigée (9.2.1).

Lot 1 : ce qui s'attaque sans compte ou avec un compte client, plus le rattrapage de 9.1.5. Les failles du
back-office, du Webservice et de l'API d'administration (lot 2) sont « sans correctif » pour l'instant, sauf quand une
vérification de la boutique montre qu'elle n'y est pas exposée.

Correctifs de fichiers :

| Correctif | Avis | 9.1.4 | 9.1.5 | Source dans PrestaShop |
|---|---|---|---|---|
| `concurrent-orders` | B8 (GHSA-r246-6gw4-pj3p, 7,5), B9 (GHSA-2676-hc74-gg7v, 7,5) | 5 fichiers | 5 fichiers | cfc7c45 et e0a193e (sans OrderController, B10), de 9.2.1 ; vide le cache Symfony |
| `customization-file` | B17 (GHSA-fg9q-mm4c-h5xc, 5,9) | 2 | 2 | 1a6d596 |
| `password-reset-token` | B18 (GHSA-g6p7-cx52-hcrj, 4,8) | 4 | 4 | 63cfad7 |
| `catch-up-9-1-5` | A1 à A5 (8,2 · 7,3 · 6,5 · 4,3 · 8,0) | 9 | intégré | fichiers officiels de 9.1.5 |

Vérifications de la boutique : `install_dir_absent` (B5, B6 : supprimer le dossier `install/` depuis la page),
`multishop_or_webservice` (B4, B7), `webservice_attachments` (B3), `admin_api_clients` (B1, B16). Modules natifs :
psgdpr 1.4.4 (GHSA-wwqh-cf9m-347f) et ps_emailsubscription 3.0.1 (GHSA-pg6j-qf29-gc43), « à mettre à jour » quand la
boutique a une version plus ancienne.

31 fichiers en tout (22 différents), chacun vérifié contre l'empreinte du fichier officiel avant d'être remplacé ; les
deux classes nouvelles de `concurrent-orders` sont créées par le correctif et supprimées par son retour arrière.
