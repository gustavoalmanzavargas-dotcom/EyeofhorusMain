import * as firebaseApp from 'firebase/app';
import { 
  getFirestore, 
  setLogLevel, 
  collection, 
  doc, 
  getDocs, 
  getDoc, 
  setDoc, 
  deleteDoc, 
  onSnapshot, 
  getDocFromServer 
} from 'firebase/firestore';
import { 
  getAuth, 
  signInWithEmailAndPassword, 
  createUserWithEmailAndPassword, 
  signOut, 
  onAuthStateChanged,
  GoogleAuthProvider,
  signInWithPopup,
  User as FirebaseUser
} from 'firebase/auth';

// Firebase web config comes from VITE_FIREBASE_* environment variables
// (see .env.example). There is intentionally no hardcoded fallback project:
// each deployment must supply its own config. Note the Firebase web apiKey
// is an identifier, not a true secret -- access is controlled by Firestore
// rules / Auth -- but config should still be env-driven, not committed.
const envConfig = {
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY,
  authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN,
  projectId: import.meta.env.VITE_FIREBASE_PROJECT_ID,
  storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET,
  messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID,
  appId: import.meta.env.VITE_FIREBASE_APP_ID,
  measurementId: import.meta.env.VITE_FIREBASE_MEASUREMENT_ID || undefined,
};

const requiredEnv: Array<[string, string | undefined]> = [
  ['VITE_FIREBASE_API_KEY', envConfig.apiKey],
  ['VITE_FIREBASE_AUTH_DOMAIN', envConfig.authDomain],
  ['VITE_FIREBASE_PROJECT_ID', envConfig.projectId],
  ['VITE_FIREBASE_APP_ID', envConfig.appId],
];
const missingEnv = requiredEnv.filter(([, v]) => !v).map(([k]) => k);

export const isValidConfig = missingEnv.length === 0;
export const appId = envConfig.appId ?? 'default-app-id';

if (!isValidConfig) {
  console.error(
    `[Eyeofhorus] Firebase is not configured: missing ${missingEnv.join(', ')}. ` +
    'Copy .env.example to .env and set the VITE_FIREBASE_* values from your ' +
    'Firebase console. The app will boot, but Auth/Firestore will not work ' +
    'until this is set.'
  );
}

// Inert placeholders for any missing field, solely so the Firebase SDK
// constructors do not throw and the UI still boots when unconfigured.
// These do not point at any real project.
const firebaseConfig = {
  apiKey: envConfig.apiKey || 'unconfigured',
  authDomain: envConfig.authDomain || 'unconfigured.firebaseapp.com',
  projectId: envConfig.projectId || 'unconfigured',
  storageBucket: envConfig.storageBucket || undefined,
  messagingSenderId: envConfig.messagingSenderId || undefined,
  appId: envConfig.appId || '1:0:web:unconfigured',
  measurementId: envConfig.measurementId,
};
const firestoreDatabaseId = import.meta.env.VITE_FIREBASE_FIRESTORE_DATABASE_ID || undefined;

// Initialize Firebase
const app = firebaseApp.initializeApp(firebaseConfig);

// Handle named database ID if present
export const db = firestoreDatabaseId
  ? getFirestore(app, firestoreDatabaseId)
  : getFirestore(app);

export const auth = getAuth(app);
export const googleProvider = new GoogleAuthProvider();

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(error: unknown, operationType: OperationType, path: string | null) {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid || null,
      email: auth.currentUser?.email || null,
      emailVerified: auth.currentUser?.emailVerified || null,
      isAnonymous: auth.currentUser?.isAnonymous || null,
      tenantId: auth.currentUser?.tenantId || null,
      providerInfo: auth.currentUser?.providerData?.map(provider => ({
        providerId: provider.providerId,
        email: provider.email,
      })) || []
    },
    operationType,
    path
  };
  console.warn('Firestore Operation Notice: ', JSON.stringify(errInfo));
  return errInfo;
}

// Validate connection to Firestore on boot
export async function testConnection() {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.warn("Please check your Firebase configuration.");
    }
  }
}
if (typeof window !== 'undefined' && isValidConfig) {
  testConnection();
}

// Firestore Agent Persistence Helpers
export async function getAgentsFromFirestore(): Promise<any[]> {
  const path = 'agents';
  try {
    const snapshot = await getDocs(collection(db, path));
    return snapshot.docs.map(d => ({ id: d.id, ...d.data() }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
    return [];
  }
}

export async function saveAgentToFirestore(agent: any): Promise<void> {
  if (!agent || !agent.id) return;
  const path = `agents/${agent.id}`;
  try {
    await setDoc(doc(db, 'agents', String(agent.id)), {
      id: String(agent.id),
      name: agent.name || 'Unnamed Agent',
      ip: agent.ip || '127.0.0.1',
      os: agent.os || 'Linux',
      version: agent.version || '4.4.1',
      status: agent.status || 'Active',
      dateAdded: agent.dateAdded || new Date().toISOString().split('T')[0],
      key: agent.key || '',
      lastSeen: agent.lastSeen || new Date().toISOString(),
      hostname: agent.hostname || agent.name || '',
      updatedAt: new Date().toISOString()
    }, { merge: true });
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function deleteAgentFromFirestore(agentId: string): Promise<void> {
  const path = `agents/${agentId}`;
  try {
    await deleteDoc(doc(db, 'agents', String(agentId)));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export function subscribeToAgents(callback: (agents: any[]) => void) {
  const path = 'agents';
  try {
    return onSnapshot(collection(db, path), (snapshot) => {
      const list = snapshot.docs.map(d => ({ id: d.id, ...d.data() }));
      callback(list);
    }, (error) => {
      handleFirestoreError(error, OperationType.LIST, path);
    });
  } catch (e) {
    return () => {};
  }
}

export {
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
  signOut,
  onAuthStateChanged,
  signInWithPopup
};
export type { FirebaseUser };

setLogLevel('silent');
