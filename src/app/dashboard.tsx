'use client';

import { FormEvent, useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import styles from './page.module.css';

interface Account {
  id: number;
  username: string;
  email: string;
  role: 'admin' | 'user';
  is_active: boolean;
  created_at: string;
}

interface PersonalRecord {
  id: number;
  title: string;
  category: string;
  confidential_data: string;
  created_at: string;
}

interface AdminAuditLog {
  id: number;
  user_id: number | null;
  username: string | null;
  action: string;
  ip_address: string;
  status: 'SUCCESS' | 'FAILED';
  timestamp: string;
}

interface ApiError {
  error?: string;
  retryAfter?: number;
}

class ApiRequestError extends Error {
  constructor(message: string, readonly retryAfter?: number) {
    super(message);
    this.name = 'ApiRequestError';
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    ...init,
    headers: {
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...init?.headers,
    },
  });
  const data: unknown = await response.json();
  if (!response.ok) {
    const apiError = typeof data === 'object' && data !== null ? data as ApiError : {};
    const message = typeof apiError.error === 'string'
      ? apiError.error
      : 'ຄຳຮ້ອງຂໍບໍ່ສຳເລັດ';
    throw new ApiRequestError(message, apiError.retryAfter);
  }
  return data as T;
}

function passwordScore(password: string): number {
  return [
    password.length >= 12,
    /[a-z]/.test(password),
    /[A-Z]/.test(password),
    /[0-9]/.test(password),
    /[^A-Za-z0-9]/.test(password),
  ].filter(Boolean).length;
}

function formatDate(value: string): string {
  return new Date(`${value.replace(' ', 'T')}Z`).toLocaleString('lo-LA', {
    dateStyle: 'medium',
    timeStyle: 'short',
  });
}

export default function AccountDashboardClient() {
  const [user, setUser] = useState<Account | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [authTab, setAuthTab] = useState<'login' | 'register'>('login');
  const [authName, setAuthName] = useState('');
  const [authEmail, setAuthEmail] = useState('');
  const [authPassword, setAuthPassword] = useState('');
  const [authRetryAfter, setAuthRetryAfter] = useState(0);
  const [records, setRecords] = useState<PersonalRecord[]>([]);
  const [recordOpen, setRecordOpen] = useState(false);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [recordTitle, setRecordTitle] = useState('');
  const [recordCategory, setRecordCategory] = useState('');
  const [recordData, setRecordData] = useState('');
  const [profileName, setProfileName] = useState('');
  const [profileEmail, setProfileEmail] = useState('');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [adminUsers, setAdminUsers] = useState<Account[]>([]);
  const [auditLogs, setAuditLogs] = useState<AdminAuditLog[]>([]);

  const loadRecords = useCallback(async () => {
    const data = await requestJson<{ records: PersonalRecord[] }>('/api/records');
    setRecords(data.records);
  }, []);

  const loadAdminCenter = useCallback(async () => {
    const [usersData, auditData] = await Promise.all([
      requestJson<{ users: Account[] }>('/api/admin/users'),
      requestJson<{ logs: AdminAuditLog[] }>('/api/admin/audit?limit=100'),
    ]);
    setAdminUsers(usersData.users);
    setAuditLogs(auditData.logs);
  }, []);

  const openWorkspace = useCallback(async (account: Account) => {
    setUser(account);
    setProfileName(account.username);
    setProfileEmail(account.email);
    await loadRecords();
    if (account.role === 'admin') await loadAdminCenter();
  }, [loadAdminCenter, loadRecords]);

  useEffect(() => {
    let active = true;
    void (async () => {
      try {
        const data = await requestJson<{ user: Account }>('/api/auth/me');
        if (active) await openWorkspace(data.user);
      } catch (requestError) {
        if (active && requestError instanceof Error && requestError.message !== 'Authentication required.') {
          setError(requestError.message);
        }
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [openWorkspace]);

  useEffect(() => {
    if (user?.role !== 'admin') return;
    const refreshAuditLog = async () => {
      try {
        const data = await requestJson<{ logs: AdminAuditLog[] }>('/api/admin/audit?limit=100');
        setAuditLogs(data.logs);
      } catch (requestError) {
        setError(requestError instanceof Error ? requestError.message : 'ດຶງບັນທຶກບໍ່ສຳເລັດ');
      }
    };
    const timer = window.setInterval(() => {
      void refreshAuditLog();
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [user?.role]);

  useEffect(() => {
    if (authRetryAfter <= 0) return;
    const timer = window.setTimeout(() => {
      setAuthRetryAfter((remaining) => Math.max(remaining - 1, 0));
    }, 1000);
    return () => window.clearTimeout(timer);
  }, [authRetryAfter]);

  const clearFeedback = () => {
    setNotice('');
    setError('');
  };

  const submitAuth = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    clearFeedback();
    setBusy(true);
    try {
      const endpoint = authTab === 'login' ? '/api/auth/login' : '/api/auth/register';
      const body = authTab === 'login'
        ? { username: authName, password: authPassword }
        : { username: authName, email: authEmail, password: authPassword };
      const data = await requestJson<{ user: Account }>(endpoint, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      setAuthPassword('');
      await openWorkspace(data.user);
      setNotice('ເຂົ້າລະບົບສຳເລັດ — ບັນຊີຂອງທ່ານປອດໄພ');
    } catch (requestError) {
      if (requestError instanceof ApiRequestError && requestError.retryAfter) {
        setAuthRetryAfter(requestError.retryAfter);
      }
      setError(requestError instanceof Error ? requestError.message : 'ຄຳຮ້ອງຂໍບໍ່ສຳເລັດ');
    } finally {
      setBusy(false);
    }
  };

  const logout = async () => {
    clearFeedback();
    setBusy(true);
    try {
      await requestJson('/api/auth/logout', { method: 'POST' });
      setUser(null);
      setRecords([]);
      setAdminUsers([]);
      setAuditLogs([]);
      setNotice('ອອກຈາກລະບົບແລ້ວ');
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'ອອກຈາກລະບົບບໍ່ສຳເລັດ');
    } finally {
      setBusy(false);
    }
  };

  const saveProfile = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!user) return;
    clearFeedback();
    setBusy(true);
    try {
      const data = await requestJson<{ user: Account }>('/api/auth/me', {
        method: 'PATCH',
        body: JSON.stringify({ username: profileName, email: profileEmail }),
      });
      setUser(data.user);
      setProfileName(data.user.username);
      setProfileEmail(data.user.email);
      setNotice('ອັບເດດຂໍ້ມູນບັນຊີສຳເລັດ');
      if (data.user.role === 'admin') await loadAdminCenter();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'ອັບເດດບໍ່ສຳເລັດ');
    } finally {
      setBusy(false);
    }
  };

  const changePassword = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    clearFeedback();
    setBusy(true);
    try {
      await requestJson('/api/auth/password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      setCurrentPassword('');
      setNewPassword('');
      setNotice('ປ່ຽນລະຫັດຜ່ານສຳເລັດ');
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'ປ່ຽນລະຫັດຜ່ານບໍ່ສຳເລັດ');
    } finally {
      setBusy(false);
    }
  };

  const startNewRecord = () => {
    setEditingId(null);
    setRecordTitle('');
    setRecordCategory('');
    setRecordData('');
    setRecordOpen(true);
  };

  const editRecord = (record: PersonalRecord) => {
    setEditingId(record.id);
    setRecordTitle(record.title);
    setRecordCategory(record.category);
    setRecordData(record.confidential_data);
    setRecordOpen(true);
  };

  const saveRecord = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    clearFeedback();
    setBusy(true);
    try {
      const path = editingId === null ? '/api/records' : `/api/records/${editingId}`;
      await requestJson(path, {
        method: editingId === null ? 'POST' : 'PUT',
        body: JSON.stringify({
          title: recordTitle,
          category: recordCategory,
          confidential_data: recordData,
        }),
      });
      await loadRecords();
      setRecordOpen(false);
      setNotice(editingId === null ? 'ບັນທຶກຂໍ້ມູນສຳເລັດ' : 'ແກ້ໄຂຂໍ້ມູນສຳເລັດ');
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'ບັນທຶກບໍ່ສຳເລັດ');
    } finally {
      setBusy(false);
    }
  };

  const deleteRecord = async (id: number) => {
    if (!window.confirm('ທ່ານຕ້ອງການລຶບລາຍການນີ້ບໍ?')) return;
    clearFeedback();
    try {
      await requestJson(`/api/records/${id}`, { method: 'DELETE' });
      await loadRecords();
      setNotice('ລຶບລາຍການສຳເລັດ');
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'ລຶບບໍ່ສຳເລັດ');
    }
  };

  const updateAdminUser = async (account: Account, update: { role?: Account['role']; is_active?: boolean }) => {
    clearFeedback();
    try {
      await requestJson(`/api/admin/users/${account.id}`, {
        method: 'PATCH',
        body: JSON.stringify(update),
      });
      await loadAdminCenter();
      setNotice('ອັບເດດສິດຜູ້ໃຊ້ສຳເລັດ');
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'ອັບເດດບໍ່ສຳເລັດ');
    }
  };

  if (loading) {
    return <main className={styles.loading}>ກຳລັງໂຫຼດ...</main>;
  }

  const strength = passwordScore(authPassword);

  return (
    <main className={styles.shell}>
      <header className={styles.topbar}>
        <Link className={styles.brand} href="/" aria-label="ໜ້າຫຼັກ">
          <span className={styles.brandIcon}>ປ</span>
          <span>
            <strong>ປອດໄພ</strong>
            <small>ຈັດການບັນຊີ ແລະ ຂໍ້ມູນ</small>
          </span>
        </Link>
        {user && (
          <div className={styles.accountBar}>
            <span className={styles.avatar}>{user.username.slice(0, 1).toUpperCase()}</span>
            <span className={styles.accountName}>
              <strong>{user.username}</strong>
              <small>{user.role === 'admin' ? 'ຜູ້ດູແລລະບົບ' : 'ສະມາຊິກ'}</small>
            </span>
            <button className={styles.buttonQuiet} type="button" onClick={logout} disabled={busy}>
              ອອກຈາກລະບົບ
            </button>
          </div>
        )}
      </header>

      <div className={styles.container}>
        {notice && <div className={styles.notice} role="status">✓ {notice}</div>}
        {error && <div className={styles.error} role="alert">! {error}</div>}

        {!user ? (
          <div className={styles.authLayout}>
            <section className={styles.hero}>
              <span className={styles.eyebrow}>ສູນຈັດການຄວາມປອດໄພ</span>
              <h1>ຂໍ້ມູນຂອງທ່ານ<br />ປອດໄພ ແລະ ຄວບຄຸມໄດ້</h1>
              <p>ເຂົ້າເຖິງບັນຊີ ແລະ ຄັງຂໍ້ມູນສ່ວນຕົວ ຜ່ານລະບົບທີ່ອອກແບບໂດຍຄຳນຶງເຖິງຄວາມປອດໄພ.</p>
              <div className={styles.heroHighlights}>
                <span>✓ ຂໍ້ມູນແຍກຕາມບັນຊີ</span>
                <span>✓ ການເຂົ້າລະບົບແບບປອດໄພ</span>
              </div>
            </section>

            <section className={`${styles.card} ${styles.authCard}`}>
              <div className={styles.cardHeading}>
                <span className={styles.iconTile}>◈</span>
                <div>
                  <h2>{authTab === 'login' ? 'ຍິນດີຕ້ອນຮັບກັບຄືນ' : 'ສ້າງບັນຊີໃໝ່'}</h2>
                  <p>{authTab === 'login' ? 'ກະລຸນາໃສ່ຂໍ້ມູນເພື່ອເຂົ້າໃຊ້' : 'ເລີ່ມໃຊ້ງານຄັງຂໍ້ມູນສ່ວນຕົວ'}</p>
                </div>
              </div>
              <div className={styles.tabs} role="tablist" aria-label="ຕົວເລືອກບັນຊີ">
                <button
                  type="button"
                  role="tab"
                  aria-selected={authTab === 'login'}
                  className={authTab === 'login' ? styles.activeTab : ''}
                  onClick={() => { setAuthTab('login'); clearFeedback(); }}
                >
                  ເຂົ້າລະບົບ
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={authTab === 'register'}
                  className={authTab === 'register' ? styles.activeTab : ''}
                  onClick={() => { setAuthTab('register'); clearFeedback(); }}
                >
                  ລົງທະບຽນ
                </button>
              </div>
              <form className={styles.form} onSubmit={submitAuth}>
                <label>
                  ຊື່ຜູ້ໃຊ້
                  <input
                    autoComplete="username"
                    maxLength={30}
                    minLength={3}
                    required
                    value={authName}
                    onChange={(event) => setAuthName(event.target.value)}
                    placeholder="ຕົວອັກສອນ, ເລກ ຫຼື _"
                  />
                </label>
                {authTab === 'register' && (
                  <label>
                    ອີເມວ
                    <input
                      type="email"
                      autoComplete="email"
                      maxLength={254}
                      required
                      value={authEmail}
                      onChange={(event) => setAuthEmail(event.target.value)}
                      placeholder="name@example.com"
                    />
                  </label>
                )}
                <label>
                  ລະຫັດຜ່ານ
                  <input
                    type="password"
                    autoComplete={authTab === 'login' ? 'current-password' : 'new-password'}
                    maxLength={72}
                    minLength={authTab === 'register' ? 12 : 1}
                    required
                    value={authPassword}
                    onChange={(event) => setAuthPassword(event.target.value)}
                    placeholder="ລະຫັດຜ່ານຂອງທ່ານ"
                  />
                </label>
                {authTab === 'register' && (
                  <div className={styles.strengthWrap}>
                    <div className={styles.strengthTrack}>
                      <progress className={styles.strengthProgress} max={5} value={strength} aria-label="ຄວາມແຂງແຮງລະຫັດຜ່ານ" />
                    </div>
                    <small>ຄວາມແຂງແຮງ: {strength < 3 ? 'ຕ້ອງປັບປຸງ' : strength < 5 ? 'ດີ' : 'ແຂງແຮງ'}</small>
                    <small>ຢ່າງໜ້ອຍ 12 ຕົວ, ມີຕົວໃຫຍ່, ຕົວນ້ອຍ, ເລກ ແລະ ສັນຍະລັກ</small>
                  </div>
                )}
                <button className={styles.buttonPrimary} type="submit" disabled={busy || authRetryAfter > 0}>
                  {busy ? 'ກຳລັງດຳເນີນການ...' : authTab === 'login' ? 'ເຂົ້າສູ່ລະບົບ →' : 'ສ້າງບັນຊີ →'}
                </button>
              </form>
              <p className={styles.formFootnote}>
                {authRetryAfter > 0
                  ? `ກະລຸນາລໍຖ້າ ${authRetryAfter} ວິນາທີ ກ່ອນລອງອີກຄັ້ງ.`
                  : 'ການເຂົ້າລະບົບຖືກຈຳກັດຈຳນວນຄັ້ງເພື່ອປ້ອງກັນການຄາດເດົາລະຫັດ.'}
              </p>
            </section>
          </div>
        ) : (
          <>
            <section className={styles.welcome}>
              <div>
                <span className={styles.eyebrow}>ແຜງຄວບຄຸມຂອງທ່ານ</span>
                <h1>ສະບາຍດີ, {user.username}</h1>
                <p>ຈັດການບັນຊີ ແລະ ຂໍ້ມູນສ່ວນຕົວຂອງທ່ານໄດ້ຈາກບ່ອນດຽວ.</p>
              </div>
              <div className={styles.secureBadge}><span>✓</span> ບັນຊີປອດໄພ</div>
            </section>

            <section className={styles.statsGrid} aria-label="ສະຖານະບັນຊີ">
              <div className={styles.statCard}><span>ຄັງຂໍ້ມູນ</span><strong>{records.length.toLocaleString('lo-LA')}</strong><small>ລາຍການສ່ວນຕົວ</small></div>
              <div className={styles.statCard}><span>ສະຖານະບັນຊີ</span><strong className={styles.statusGreen}>✓ ໃຊ້ງານຢູ່</strong><small>ຢືນຢັນໂດຍລະບົບ</small></div>
              <div className={styles.statCard}><span>ບົດບາດ</span><strong>{user.role === 'admin' ? 'ຜູ້ດູແລ' : 'ຜູ້ໃຊ້'}</strong><small>{user.email}</small></div>
            </section>

            <div className={styles.contentGrid}>
              <section className={styles.card}>
                <div className={styles.sectionHeading}>
                  <div><span className={styles.eyebrow}>ຂໍ້ມູນບັນຊີ</span><h2>ໂປຣໄຟລ໌ ແລະ ຄວາມປອດໄພ</h2></div>
                </div>
                <form className={styles.form} onSubmit={saveProfile}>
                  <label>ຊື່ຜູ້ໃຊ້<input value={profileName} maxLength={30} minLength={3} required onChange={(event) => setProfileName(event.target.value)} /></label>
                  <label>ອີເມວ<input type="email" value={profileEmail} maxLength={254} required onChange={(event) => setProfileEmail(event.target.value)} /></label>
                  <button className={styles.buttonSecondary} type="submit" disabled={busy}>ບັນທຶກການປ່ຽນແປງ</button>
                </form>
                <div className={styles.divider} />
                <h3>ປ່ຽນລະຫັດຜ່ານ</h3>
                <form className={styles.form} onSubmit={changePassword}>
                  <label>ລະຫັດຜ່ານປັດຈຸບັນ<input type="password" autoComplete="current-password" maxLength={128} required value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} /></label>
                  <label>ລະຫັດຜ່ານໃໝ່<input type="password" autoComplete="new-password" minLength={12} maxLength={72} required value={newPassword} onChange={(event) => setNewPassword(event.target.value)} /></label>
                  <button className={styles.buttonSecondary} type="submit" disabled={busy}>ປ່ຽນລະຫັດຜ່ານ</button>
                </form>
              </section>

              <section className={styles.card}>
                <div className={styles.sectionHeading}>
                  <div><span className={styles.eyebrow}>ຂໍ້ມູນທີ່ເກັບຢ່າງປອດໄພ</span><h2>ຄັງຂໍ້ມູນສ່ວນຕົວ</h2></div>
                  <button className={styles.buttonPrimarySmall} type="button" onClick={startNewRecord}>＋ ເພີ່ມລາຍການ</button>
                </div>
                {records.length === 0 ? (
                  <div className={styles.emptyState}><span>▤</span><strong>ຍັງບໍ່ມີຂໍ້ມູນ</strong><p>ເພີ່ມລາຍການທຳອິດເພື່ອຈັດເກັບຢ່າງປອດໄພ.</p></div>
                ) : (
                  <div className={styles.recordList}>
                    {records.map((record) => (
                      <article className={styles.record} key={record.id}>
                        <span className={styles.recordIcon}>▤</span>
                        <div className={styles.recordBody}>
                          <div className={styles.recordTitle}><h3>{record.title}</h3><span>{record.category}</span></div>
                          <p>{record.confidential_data}</p>
                          <small>ເພີ່ມເມື່ອ {formatDate(record.created_at)}</small>
                        </div>
                        <div className={styles.recordActions}>
                          <button type="button" onClick={() => editRecord(record)} aria-label={`ແກ້ໄຂ ${record.title}`}>ແກ້ໄຂ</button>
                          <button className={styles.deleteButton} type="button" onClick={() => void deleteRecord(record.id)} aria-label={`ລຶບ ${record.title}`}>ລຶບ</button>
                        </div>
                      </article>
                    ))}
                  </div>
                )}
              </section>
            </div>

            <section className={styles.card}>
              <div className={styles.sectionHeading}>
                <div><span className={styles.eyebrow}>ການປ້ອງກັນແບບຫຼາຍຊັ້ນ</span><h2>ສະຖານະຄວາມປອດໄພ</h2></div>
                <span className={styles.secureBadge}><span>✓</span> ກຳລັງໃຊ້ງານ</span>
              </div>
              <div className={styles.securityGrid}>
                {[
                  ['◈', 'HttpOnly JWT', 'ຄຸກກີປອດໄພ · SameSite Strict'],
                  ['▣', 'Bcrypt Hash', 'ລະຫັດຜ່ານເຂົ້າລະຫັດ cost 12'],
                  ['✓', 'Zod Validation', 'ກວດສອບຂໍ້ມູນທຸກຄຳຮ້ອງຂໍ'],
                  ['⌘', 'Parameterized SQL', 'ປ້ອງກັນ SQL Injection'],
                  ['⏱', 'Rate Limiter', 'ຈຳກັດການພະຍາຍາມເຂົ້າລະບົບ'],
                  ['⬡', 'CSP Headers', 'ຈຳກັດສະຄຣິບ ແລະ ເນື້ອຫາ'],
                ].map(([icon, title, description]) => (
                  <div className={styles.securityItem} key={title}>
                    <span className={styles.securityIcon}>{icon}</span>
                    <div><strong>{title}</strong><small>{description}</small></div>
                    <span className={styles.checkmark} aria-label="ເປີດໃຊ້">✓</span>
                  </div>
                ))}
              </div>
            </section>

            {user.role === 'admin' && (
              <section className={styles.card}>
                <div className={styles.sectionHeading}>
                  <div><span className={styles.eyebrow}>ສະເພາະຜູ້ດູແລລະບົບ</span><h2>ສູນຄວາມປອດໄພ</h2></div>
                  <button className={styles.buttonSecondary} type="button" onClick={() => void loadAdminCenter()}>↻ ໂຫຼດຂໍ້ມູນໃໝ່</button>
                </div>
                <div className={styles.adminGrid}>
                  <div>
                    <h3>ຈັດການບັນຊີ <span className={styles.countPill}>{adminUsers.length}</span></h3>
                    <div className={styles.adminList}>
                      {adminUsers.map((account) => (
                        <div className={styles.adminUser} key={account.id}>
                          <div><strong>{account.username}</strong><small>{account.email}</small></div>
                          <span className={account.is_active ? styles.activePill : styles.inactivePill}>{account.is_active ? 'ໃຊ້ງານ' : 'ປິດໃຊ້'}</span>
                          <select
                            aria-label={`ບົດບາດ ${account.username}`}
                            value={account.role}
                            onChange={(event) => void updateAdminUser(account, { role: event.target.value as Account['role'] })}
                          >
                            <option value="user">ຜູ້ໃຊ້</option>
                            <option value="admin">ຜູ້ດູແລ</option>
                          </select>
                          <button
                            className={account.is_active ? styles.deleteButton : styles.activateButton}
                            type="button"
                            onClick={() => void updateAdminUser(account, { is_active: !account.is_active })}
                            disabled={account.id === user.id}
                          >
                            {account.is_active ? 'ປິດ' : 'ເປີດ'}
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                  <div>
                    <h3>ບັນທຶກການກວດສອບ <span className={styles.countPill}>{auditLogs.length}</span></h3>
                    <div className={styles.auditList}>
                      {auditLogs.map((log) => (
                        <div className={styles.auditRow} key={log.id}>
                          <span className={log.status === 'SUCCESS' ? styles.auditSuccess : styles.auditFailure}>{log.status === 'SUCCESS' ? '✓' : '!'}</span>
                          <div><strong>{log.action}</strong><small>{log.username ?? 'ບໍ່ລະບຸ'} · {log.ip_address} · {formatDate(log.timestamp)}</small></div>
                        </div>
                      ))}
                      {auditLogs.length === 0 && <p className={styles.muted}>ຍັງບໍ່ມີບັນທຶກ.</p>}
                    </div>
                  </div>
                </div>
              </section>
            )}
          </>
        )}

        <footer className={styles.footer}>
          <span>© {new Date().getFullYear()} ປອດໄພ · ຈັດການຂໍ້ມູນຢ່າງຮັບຜິດຊອບ</span>
          <span>ເຊສຊັນເຂົ້າລະຫັດ · ການປ້ອງກັນຫຼາຍຊັ້ນ</span>
        </footer>
      </div>

      {recordOpen && (
        <div className={styles.modalBackdrop} role="presentation" onMouseDown={(event) => {
          if (event.target === event.currentTarget) setRecordOpen(false);
        }}>
          <section className={styles.modal} role="dialog" aria-modal="true" aria-labelledby="record-modal-title">
            <div className={styles.sectionHeading}>
              <div><span className={styles.eyebrow}>ຄັງຂໍ້ມູນສ່ວນຕົວ</span><h2 id="record-modal-title">{editingId === null ? 'ເພີ່ມລາຍການໃໝ່' : 'ແກ້ໄຂລາຍການ'}</h2></div>
              <button className={styles.closeButton} type="button" onClick={() => setRecordOpen(false)} aria-label="ປິດ">×</button>
            </div>
            <form className={styles.form} onSubmit={saveRecord}>
              <label>ຫົວຂໍ້<input required maxLength={120} value={recordTitle} onChange={(event) => setRecordTitle(event.target.value)} placeholder="ຕົວຢ່າງ: ຂໍ້ມູນສຳຄັນ" /></label>
              <label>ໝວດໝູ່<input required maxLength={60} value={recordCategory} onChange={(event) => setRecordCategory(event.target.value)} placeholder="ຕົວຢ່າງ: ສ່ວນຕົວ" /></label>
              <label>ລາຍລະອຽດ<textarea required maxLength={10000} rows={5} value={recordData} onChange={(event) => setRecordData(event.target.value)} placeholder="ຂໍ້ມູນທີ່ຈະບັນທຶກ..." /></label>
              <div className={styles.modalActions}>
                <button className={styles.buttonSecondary} type="button" onClick={() => setRecordOpen(false)}>ຍົກເລີກ</button>
                <button className={styles.buttonPrimary} type="submit" disabled={busy}>{busy ? 'ກຳລັງບັນທຶກ...' : 'ບັນທຶກຂໍ້ມູນ'}</button>
              </div>
            </form>
          </section>
        </div>
      )}
    </main>
  );
}
