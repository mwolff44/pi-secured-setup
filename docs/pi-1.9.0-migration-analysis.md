# Analyse de migration Pi 1.6.0 → 1.9.0

## Contrat et dépendances

Les trois peer dependencies `@earendil-works/pi-ai`, `pi-coding-agent` et `pi-tui` passent de `^1.6.0` à `^1.9.0` : Pi 1.6 à 1.8 ne sont plus couverts par la plage déclarée. Le lockfile résout Pi et `pi-mcp` en 1.9.0. Les paquets Pi directs indiquent toujours `node >=22.19.0` ; la CI reste sur Node 22.

La mise à jour fait passer `cross-spawn` de 7.0.6 à 7.1.2 dans l'arbre de ce dépôt et corrige le constat critique de [GHSA-ghv9-86vm-4v8m](https://github.com/advisories/GHSA-ghv9-86vm-4v8m). Les dépendances d'une installation consommatrice sont résolues par son propre environnement : ce lockfile ne les impose pas. Les overrides `protobufjs` et `ws` restent inchangés.

## Vérification et limites

Sur Node 26.14.0 / npm 12.2.3, `npm ci --ignore-scripts`, `npm run typecheck`, `npm test` (561 tests), `npm run test:coverage` (91,94 % des lignes) et les audits aux seuils `critical` et `high` ont réussi après la mise à jour. L'audit signalait encore 4 paquets de sévérité modérée et 1 de sévérité faible. Ces constats peuvent évoluer avec le registre.

Ces vérifications ne remplacent ni l'exécution CI sous Node 22 ni un test manuel de chargement dans un hôte Pi 1.9.0 : ils n'ont pas été effectués localement pour cette migration. Les tests utilisant des mocks ne prouvent pas à eux seuls la compatibilité runtime complète de l'extension.
