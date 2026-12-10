# What the gate reads

This page is generated. Do not edit it by hand. To rebuild it, run `deployvouch coverage --schema schema.json`, where the file is the output of `terraform providers schema -json`.

Measured against the aws 6.75.0, azurerm 5.16.0, google 8.12.0, helm 3.3.0 and kubernetes 3.6.0 providers.

Of 4395 resource types, 732 have a rule written for them, 1390 more have at least one setting the gate reads by its name, and 2273 have nothing the gate reads.

| Provider | Resource types | Rule written for the type | Read by setting name only | Nothing read |
|---|---|---|---|---|
| aws | 1775 | 134 | 360 | 1281 |
| azurerm | 1115 | 57 | 179 | 879 |
| google | 1423 | 502 | 849 | 72 |
| helm | 1 | 1 | 0 | 0 |
| kubernetes | 81 | 38 | 2 | 41 |

A type with nothing read still counts toward SW007 when it is deleted, and SW016 when it is dropped from state.

## Settings read by name

These are read on every resource type, except where a rule written for the type already reads them.

| Kind of setting | Rule | Resource types that have one |
|---|---|---|
| Public switches | SW005 | 85 |
| Sharing with other accounts | SW005 | 37 |
| Policy documents | SW004 | 87 |
| Encryption at rest | SW006 | 318 |
| Inbound address ranges | SW003 | 39 |
| Encryption in transit | SW013 | 43 |
| Logging switches | SW010 | 34 |
| Sign-in settings | SW017 | 89 |
| Versions | SW015 | 56 |
| Deletion guards and retention | SW002 | 1011 |

Reading by name is a guess from what a setting is called. It catches a switch being turned the unsafe way. It does not know what a type-specific value means, so a rule written for the type always reads more.
