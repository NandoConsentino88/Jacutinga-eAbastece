import { initializeTestEnvironment, RulesTestEnvironment, assertFails, assertSucceeds } from '@firebase/rules-unit-testing';
import { readFileSync } from 'fs';
import { resolve } from 'path';
import { setDoc, doc, updateDoc, deleteDoc, getDoc, addDoc, collection, getDocs, query } from 'firebase/firestore';
import { describe, beforeAll, afterAll, beforeEach, it } from 'vitest';

let testEnv: RulesTestEnvironment;

describe('Firestore Security Rules', () => {
  beforeAll(async () => {
    testEnv = await initializeTestEnvironment({
      projectId: 'jacutinga-abastecimento',
      firestore: {
        rules: readFileSync(resolve(__dirname, 'firestore.rules'), 'utf8'),
      },
    });
  });

  afterAll(async () => {
    await testEnv.cleanup();
  });

  beforeEach(async () => {
    await testEnv.clearFirestore();
  });

  describe('Motoristas Autorizados', () => {
    it('1. Ghost Field: Should deny creating a motorista with a ghost field', async () => {
      const db = testEnv.authenticatedContext('admin_uid', { email: 'lfnanducc@gmail.com' }).firestore();
      const ref = doc(db, 'motoristas_autorizados', '12345678901');
      await assertFails(setDoc(ref, {
        cpf: '12345678901',
        nome: 'John Doe',
        secretaria: 'Saúde',
        nivel_acesso: 'Admin',
        ativo: true,
        ghostField: 'should fail' // Not in schema
      }));
    });

    it('2. Privilege Escalation (Create): Gestor cannot create an Admin', async () => {
      // Setup a gestor
      await testEnv.withSecurityRulesDisabled(async (context) => {
        const adminDb = context.firestore();
        await setDoc(doc(adminDb, 'motoristas_autorizados', 'gestor1'), {
          cpf: 'gestor1', nome: 'Gestor', secretaria: 'Obras', nivel_acesso: 'Gestor', ativo: true
        });
      });

      const db = testEnv.authenticatedContext('gestor_uid', { email: 'gestor1@jacutinga.gov.br' }).firestore();
      const ref = doc(db, 'motoristas_autorizados', 'new_admin');
      
      await assertFails(setDoc(ref, {
        cpf: 'new_admin',
        nome: 'New Admin',
        secretaria: 'Obras',
        nivel_acesso: 'Admin', // Gestor creating Admin is forbidden
        ativo: true
      }));

      // Gestor creating Motorista should succeed
      const ref2 = doc(db, 'motoristas_autorizados', 'new_motorista');
      await assertSucceeds(setDoc(ref2, {
        cpf: 'new_motorista',
        nome: 'New Motorista',
        secretaria: 'Obras',
        nivel_acesso: 'Motorista', 
        ativo: true
      }));
    });

    it('3. Privilege Escalation (Update): Gestor cannot update their own access level', async () => {
      // Setup a gestor
      await testEnv.withSecurityRulesDisabled(async (context) => {
        const adminDb = context.firestore();
        await setDoc(doc(adminDb, 'motoristas_autorizados', 'gestor1'), {
          cpf: 'gestor1', nome: 'Gestor', secretaria: 'Obras', nivel_acesso: 'Gestor', ativo: true
        });
      });

      const db = testEnv.authenticatedContext('gestor_uid', { email: 'gestor1@jacutinga.gov.br' }).firestore();
      const ref = doc(db, 'motoristas_autorizados', 'gestor1');
      
      await assertFails(updateDoc(ref, {
        nivel_acesso: 'Admin'
      }));

      await assertSucceeds(updateDoc(ref, {
        nome: 'Gestor Updated'
      }));
    });
  });

  describe('Abastecimentos', () => {
    it('4. Ghost Field: Should deny creating an abastecimento with ghost fields', async () => {
      const db = testEnv.authenticatedContext('user_uid').firestore();
      const ref = doc(db, 'abastecimentos', 'ab1');
      
      await assertFails(setDoc(ref, {
        userId: 'user_uid',
        createdAt: new Date(), // It requires request.time, client Timestamp might fail or succeed depending on mock, but the ghost field definitely fails
        isVerified: true // Ghost field
      }));
    });

    it('5. Spoof User: Should deny if userId != request.auth.uid', async () => {
      const db = testEnv.authenticatedContext('hacker_uid').firestore();
      const ref = doc(db, 'abastecimentos', 'ab2');
      
      await assertFails(setDoc(ref, {
        userId: 'victim_uid',
        createdAt: new Date()
      }));
    });

    it('6. Timetravel: Should deny if createdAt is not request.time', async () => {
      const db = testEnv.authenticatedContext('user_uid').firestore();
      const ref = doc(db, 'abastecimentos', 'ab3');
      
      const oneHourAgo = new Date(Date.now() - 3600000);
      await assertFails(setDoc(ref, {
        userId: 'user_uid',
        createdAt: oneHourAgo 
      }));
    });
    
    it('7. Modification: Regular user cannot update an abastecimento', async () => {
      await testEnv.withSecurityRulesDisabled(async (context) => {
        const adminDb = context.firestore();
        await setDoc(doc(adminDb, 'abastecimentos', 'ab4'), {
          userId: 'user_uid',
          createdAt: new Date()
        });
      });

      const db = testEnv.authenticatedContext('user_uid').firestore();
      const ref = doc(db, 'abastecimentos', 'ab4');
      
      await assertFails(updateDoc(ref, {
        valor_total: 100
      }));
    });
  });

  describe('Postos & Veiculos', () => {
    it('8. Delete: Regular user cannot delete a posto', async () => {
      await testEnv.withSecurityRulesDisabled(async (context) => {
        await setDoc(doc(context.firestore(), 'postos', '123'), {
          cnpj: '123', nome_fantasia: 'Posto Teste', ativo: true
        });
        await setDoc(doc(context.firestore(), 'motoristas_autorizados', 'user1'), {
          cpf: 'user1', nome: 'Motorista', secretaria: 'Obras', nivel_acesso: 'Motorista', ativo: true
        });
      });

      const db = testEnv.authenticatedContext('user_uid', { email: 'user1@jacutinga.gov.br' }).firestore();
      const ref = doc(db, 'postos', '123');
      
      await assertFails(deleteDoc(ref));
    });

    it('9. Blanket Query: Unauthenticated user cannot list veiculos', async () => {
      const db = testEnv.unauthenticatedContext().firestore();
      
      await assertFails(getDocs(collection(db, 'veiculos')));
    });

    it('10. Veiculo Poisoning: Gestor cannot create a vehicle with invalid fields', async () => {
      await testEnv.withSecurityRulesDisabled(async (context) => {
        await setDoc(doc(context.firestore(), 'motoristas_autorizados', 'gestor2'), {
          cpf: 'gestor2', nome: 'Gestor', secretaria: 'Obras', nivel_acesso: 'Gestor', ativo: true
        });
      });

      const db = testEnv.authenticatedContext('gestor_uid', { email: 'gestor2@jacutinga.gov.br' }).firestore();
      const ref = doc(db, 'veiculos', 'ABC1234');
      
      await assertFails(setDoc(ref, {
        placa: 'ABC1234',
        modelo: 'Fusca',
        secretaria: 'Obras',
        ativo: true,
        extraConfig: 'hacker' // Unauthorized field
      }));
    });
  });
});
