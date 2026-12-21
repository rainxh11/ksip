# Architecture illustrations

Each diagram has a rendered SVG (embedded in Markdown), PNG for viewers that do not support SVG, and editable Graphviz DOT source. Regenerate using `dot -Tsvg diagram.dot -o diagram.svg` or `dot -Tpng diagram.dot -o diagram.png`.

## System architecture

![System architecture](01-system.svg)

[PNG](01-system.png) · [DOT](01-system.dot)

## Typed host / guest ABI

![Typed host / guest ABI](02-abi.svg)

[PNG](02-abi.png) · [DOT](02-abi.dot)

## Request and transaction lifecycle

![Request and transaction lifecycle](03-request.svg)

[PNG](03-request.png) · [DOT](03-request.dot)

## SDK generation and distribution

![SDK generation and distribution](04-sdk.svg)

[PNG](04-sdk.png) · [DOT](04-sdk.dot)

## Configuration injection

![Configuration injection](05-config.svg)

[PNG](05-config.png) · [DOT](05-config.dot)

## Asynchronous operation and cancellation

![Asynchronous operation and cancellation](06-async.svg)

[PNG](06-async.png) · [DOT](06-async.dot)

## Safe routing fallback

![Safe routing fallback](07-fallback.svg)

[PNG](07-fallback.png) · [DOT](07-fallback.dot)

## Concurrency and worker pools

![Concurrency and worker pools](08-workers.svg)

[PNG](08-workers.png) · [DOT](08-workers.dot)

## Deployment generations and affinity

![Deployment generations and affinity](09-hot-swap.svg)

[PNG](09-hot-swap.png) · [DOT](09-hot-swap.dot)

## Private integration lab

![Private integration lab](10-lab.svg)

[PNG](10-lab.png) · [DOT](10-lab.dot)
