import type { Profile } from '@/types/types';

export interface ServerAuthSession {
  id: string;
  email: string;
  profile: Profile;
}

export interface ServerInvitation {
  id: string;
  email: string;
  token: string;
  expires_at: string;
}

interface SessionResponse {
  session: ServerAuthSession | null;
}

interface UsersResponse {
  users: Array<{ profile: Profile }>;
}

const apiBaseUrl = import.meta.env.VITE_API_BASE_URL?.replace(/\/+$/, '');

export function isApiAuthMode(): boolean {
  return import.meta.env.VITE_AUTH_MODE === 'api';
}

async function authRequest<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  if (!apiBaseUrl) {
    throw new Error('VITE_API_BASE_URL must be set when API authentication is enabled.');
  }

  const response = await fetch(`${apiBaseUrl}/api/v1/auth${path}`, {
    ...init,
    credentials: 'include',
    headers: {
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      ...init.headers,
    },
  });

  if (response.status === 204) return undefined as T;
  const responseText = await response.text();
  let payload: { error?: { message?: string } } | T;
  try {
    payload = JSON.parse(responseText) as { error?: { message?: string } } | T;
  } catch {
    throw new Error('The authentication service returned an invalid response.');
  }

  if (!response.ok) {
    const errorPayload = payload as { error?: { message?: string } };
    throw new Error(errorPayload.error?.message ?? 'The authentication request failed.');
  }
  return payload as T;
}

export async function fetchServerSession(): Promise<ServerAuthSession | null> {
  const result = await authRequest<SessionResponse>('/session');
  return result.session;
}

export async function signInWithServer(
  email: string,
  password: string,
): Promise<ServerAuthSession> {
  const result = await authRequest<SessionResponse>('/login', {
    method: 'POST',
    body: JSON.stringify({ email, password }),
  });
  if (!result.session) {
    throw new Error('The authentication service did not create a session.');
  }
  return result.session;
}

export async function signOutFromServer(): Promise<void> {
  await authRequest<void>('/logout', { method: 'POST' });
}

export async function changeServerPassword(
  currentPassword: string,
  newPassword: string,
): Promise<void> {
  await authRequest<void>('/password', {
    method: 'PATCH',
    body: JSON.stringify({ currentPassword, newPassword }),
  });
}

export async function acceptServerInvitation(
  token: string,
  password: string,
): Promise<ServerAuthSession> {
  const result = await authRequest<SessionResponse>('/invitations/accept', {
    method: 'POST',
    body: JSON.stringify({ token, password }),
  });
  if (!result.session) {
    throw new Error('The invitation did not create an authenticated session.');
  }
  return result.session;
}

export async function fetchServerUsers(): Promise<Profile[]> {
  const result = await authRequest<UsersResponse>('/users');
  return result.users.map((user) => user.profile);
}

export async function createServerInvitation(input: {
  email: string;
  firstName: string;
  lastName: string;
  tenantId: string;
  role: 'admin' | 'user';
}): Promise<ServerInvitation> {
  const result = await authRequest<{ invitation: ServerInvitation }>('/invitations', {
    method: 'POST',
    body: JSON.stringify(input),
  });
  return result.invitation;
}

export async function updateServerUser(
  userId: string,
  patch: {
    firstName?: string;
    lastName?: string;
    role?: 'admin' | 'user';
    isActive?: boolean;
  },
): Promise<Profile> {
  const result = await authRequest<{ user: { profile: Profile } }>(`/users/${userId}`, {
    method: 'PATCH',
    body: JSON.stringify(patch),
  });
  return result.user.profile;
}
