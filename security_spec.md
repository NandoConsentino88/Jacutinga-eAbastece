# Security Spec for Firebase Applet

## 1. Data Invariants
1. **Abastecimentos**: 
   - A user can only create an `abastecimento` for themselves (`userId` == `request.auth.uid`).
   - Timestamps must be generated securely by the server (`request.time`).
   - An `abastecimento` is an immutable record from the user's perspective. Only Admins can modify or delete it.
2. **Motoristas Autorizados**: 
   - The document ID represents the CPF.
   - `nivel_acesso` can be `Admin`, `Gestor`, or `Motorista`. 
   - `Gestores` can only create up to `Motorista` level and cannot escalate their own privileges or anyone else's.
   - Only `Admins` can delete other drivers or escalate privileges.
3. **Veiculos** & **Postos**: 
   - Read is allowed for any authenticated user.
   - Creation and updates are allowed for `Gestores` and `Admins`.
   - Deletion is allowed for `Gestores` and `Admins`.
4. **Authentication & Roles**:
   - Super Admin identity is bootstrapped securely via email constraints (`lfnanducc@gmail.com`).
   - Database Admins and Gestores are verified by accessing the `/motoristas_autorizados/` document associated with the `request.auth.token.email`.

## 2. The "Dirty Dozen" Payloads

1. **Abastecimentos Ghost Field**: Attempt to create an `abastecimento` with a field that is NOT in the schema (e.g., `isVerified: true`). Must be DENIED.
2. **Abastecimentos Spoof User**: Attempt to create an `abastecimento` where `userId` belongs to someone else. Must be DENIED.
3. **Abastecimentos Modification**: Attempt to update an `abastecimento` as a regular user. Must be DENIED.
4. **Abastecimentos Invalid Keys**: Attempt to create an `abastecimento` without the `createdAt` or `userId` keys. Must be DENIED.
5. **Abastecimentos Timetravel**: Attempt to create an `abastecimento` where `createdAt` is a past date, not `request.time`. Must be DENIED.
6. **Privilege Escalation (Create)**: Gestor attempts to create a new `motorista_autorizado` with `nivel_acesso` = `Admin` or `Gestor`. Must be DENIED.
7. **Privilege Escalation (Update)**: Gestor attempts to update their own or someone else's `nivel_acesso` to `Admin`. Must be DENIED.
8. **Motorista Shadow Field**: Admin creates a `motorista` with a ghost field `superpowers: true`. Must be DENIED.
9. **Veiculo Poisoning**: Gestor attempts to create a vehicle with an array of 500 fuel types or a deeply nested payload. Must be DENIED (via size guards and strict typing).
10. **Posto Delete by Regular User**: Regular motorista attempts to delete a `posto`. Must be DENIED.
11. **Abastecimento ID Overflow**: Attempt to create an `abastecimento` with a 2000-character document ID. Must be DENIED (via `isValidId`).
12. **Blanket Query Attempt**: Unauthenticated user attempts to list `veiculos`. Must be DENIED.

## 3. The Test Runner
The test runner will evaluate all operations using `@firebase/rules-unit-testing`, enforcing strict schema and access paths. 
We will implement an automated Jest test file (`firestore.rules.test.ts`) covering these scenarios.
