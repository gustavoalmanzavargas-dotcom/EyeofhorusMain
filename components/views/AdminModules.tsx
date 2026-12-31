import React, { useState } from 'react';
import { t } from '../../services/i18n';
import { UserPlus, PlusCircle, Trash2, Key, Shield } from 'lucide-react';
import { PageHeader, Modal } from '../UI';
import { Table } from '../Table';
import { User, Role, Policy } from '../../types';
import { api } from '../../services/api';

export const UsersView: React.FC<{ data: User[]; roles: Role[]; onRefresh?: () => void }> = ({ data, roles, onRefresh }) => {
    const [isModalOpen, setIsModalOpen] = useState(false);
    const [newUser, setNewUser] = useState({ name: '', email: '', password: '', roleId: roles[0]?.id || '' });

    const handleAddUser = async () => {
        await api.createUser(newUser);
        setIsModalOpen(false);
        setNewUser({ name: '', email: '', password: '', roleId: roles[0]?.id || '' });
        if (onRefresh) onRefresh();
    };

    const handleDeleteUser = async (id: string) => {
        await api.deleteUser(id);
        if (onRefresh) onRefresh();
    };

    const getRoleName = (roleId: string) => roles.find(r => r.id === roleId)?.name || 'No data yet';

    return (
        <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
            <PageHeader title="User Account Management">
                <button onClick={() => setIsModalOpen(true)} className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2 px-5 rounded-full flex items-center shadow-lg transition-transform hover:scale-105">
                    <UserPlus size={18} className="mr-2" />Add User
                </button>
            </PageHeader>

            <div className="p-4 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800 rounded-2xl text-xs font-semibold text-amber-800 dark:text-amber-200">
{t('Adding a user here creates a real login account with the password you set; deleting one removes the login. The assigned role carries access policies that the server enforces per route category.')}
            </div>

            <Table<User> 
                headers={['Full Name', 'Email Address', 'Assigned Role', 'Actions']} 
                data={data} 
                renderRow={(user) => (
                    <tr key={user.id} className="border-b border-gray-700 hover:bg-gray-700/50 transition-colors">
                        <td className="p-3 font-medium text-white">{user.name}</td>
                        <td className="p-3 text-gray-300 font-mono text-xs">{user.email}</td>
                        <td className="p-3">
                            <span className="px-2.5 py-1 bg-indigo-900/40 text-indigo-300 rounded text-xs font-semibold">
                                {getRoleName(user.roleId)}
                            </span>
                        </td>
                        <td className="p-3">
                            <button onClick={() => handleDeleteUser(user.id)} className="p-1.5 hover:bg-red-950/40 text-red-400 rounded transition-colors" title="Delete User">
                                <Trash2 size={16} />
                            </button>
                        </td>
                    </tr>
                )} 
            />

            <Modal isOpen={isModalOpen} onClose={() => setIsModalOpen(false)} title="Create User Account">
                <div className="space-y-4">
                    <input type="text" placeholder={t('Full Name')} value={newUser.name} onChange={e => setNewUser({...newUser, name: e.target.value})} className="w-full bg-gray-700 border border-gray-600 rounded-md p-2 text-white text-sm" />
                    <input type="email" placeholder={t('Email Address')} value={newUser.email} onChange={e => setNewUser({...newUser, email: e.target.value})} className="w-full bg-gray-700 border border-gray-600 rounded-md p-2 text-white text-sm" />
                    <input type="password" placeholder={t('Password (min 8 characters)')} value={newUser.password} onChange={e => setNewUser({...newUser, password: e.target.value})} className="w-full bg-gray-700 border border-gray-600 rounded-md p-2 text-white text-sm" />
                    <select value={newUser.roleId} onChange={e => setNewUser({...newUser, roleId: e.target.value})} className="w-full bg-gray-700 border border-gray-600 rounded-md p-2 text-white text-sm">
                        {roles.map(role => <option key={role.id} value={role.id}>{role.name}</option>)}
                    </select>
                </div>
                <div className="mt-6 flex justify-end">
                    <button onClick={handleAddUser} className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2 px-6 rounded-full text-sm">{t('Add Directory Record')}</button>
                </div>
            </Modal>
        </div>
    );
};

export const RolesView: React.FC<{ data: Role[]; policies: Policy[]; onRefresh?: () => void }> = ({ data, policies, onRefresh }) => {
    const [isModalOpen, setIsModalOpen] = useState(false);
    const [editingId, setEditingId] = useState<string | null>(null);
    const [error, setError] = useState<string | null>(null);
    const [currentRole, setCurrentRole] = useState<{name: string, description: string, policyIds: string[]}>({ name: '', description: '', policyIds: [] });

    const handleSaveRole = async () => {
        try {
            if (editingId) await api.updateRole(editingId, currentRole);
            else await api.createRole(currentRole);
            setIsModalOpen(false);
            setEditingId(null);
            setError(null);
            setCurrentRole({ name: '', description: '', policyIds: [] });
            if (onRefresh) onRefresh();
        } catch (e: any) { setError(e?.message || 'Failed to save role.'); }
    };

    const handleDeleteRole = async (role: Role) => {
        try { await api.deleteRole(role.id); setError(null); if (onRefresh) onRefresh(); }
        catch (e: any) { setError(e?.message || 'Failed to delete role.'); }
    };

    const handlePolicyChange = (policyId: string) => {
        const policyIds = currentRole.policyIds.includes(policyId)
            ? currentRole.policyIds.filter(id => id !== policyId)
            : [...currentRole.policyIds, policyId];
        setCurrentRole({ ...currentRole, policyIds });
    };

    return (
        <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
            <PageHeader title="Role-Based Access Control (RBAC)">
                <button onClick={() => { setEditingId(null); setCurrentRole({ name: '', description: '', policyIds: [] }); setIsModalOpen(true); }} className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2 px-5 rounded-full flex items-center shadow-lg transition-transform hover:scale-105">
                    <PlusCircle size={18} className="mr-2" />Add Role
                </button>
            </PageHeader>

            {error && <div className="p-4 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800 rounded-2xl text-xs font-semibold text-red-800 dark:text-red-200">{error}</div>}
            <Table<Role>
                headers={['Role Name', 'Description', 'Attached Policies', 'Actions']}
                data={data} 
                renderRow={(role) => (
                    <tr key={role.id} className="border-b border-gray-700 hover:bg-gray-700/50 transition-colors">
                        <td className="p-3 font-semibold text-white">{role.name}</td>
                        <td className="p-3 text-gray-300 text-sm">{role.description}</td>
                        <td className="p-3">
                            <span className="px-2.5 py-1 bg-indigo-900/40 text-indigo-300 rounded text-xs font-bold">
                                {role.policyIds?.length || 0} Policies Enabled
                            </span>
                            <div className="text-[11px] text-gray-400 font-mono mt-1">
                                {(role.permissions || role.policyIds.map(id => policies.find(p => p.id === id)?.resource).filter(Boolean)).join(', ') || t('No permissions granted')}
                            </div>
                        </td>
                        <td className="p-3">
                            <div className="flex items-center gap-2">
                                <button onClick={() => { setEditingId(role.id); setCurrentRole({ name: role.name, description: role.description, policyIds: role.policyIds || [] }); setIsModalOpen(true); }} className="px-3 py-1.5 bg-gray-700 hover:bg-gray-600 text-white rounded-lg text-xs font-bold">{t('Edit')}</button>
                                {!role.builtin && (
                                    <button onClick={() => handleDeleteRole(role)} className="p-1.5 hover:bg-red-950/40 text-red-400 rounded transition-colors" title={t('Delete role')}>
                                        <Trash2 size={16} />
                                    </button>
                                )}
                            </div>
                        </td>
                    </tr>
                )} 
            />

            <Modal isOpen={isModalOpen} onClose={() => setIsModalOpen(false)} title={editingId ? 'Edit Security Role' : 'Create Security Role'}>
                <div className="space-y-4">
                    <input type="text" placeholder={t('Role Name')} value={currentRole.name} onChange={e => setCurrentRole({...currentRole, name: e.target.value})} className="w-full bg-gray-700 border border-gray-600 rounded-md p-2 text-white text-sm" />
                    <textarea placeholder={t('Description')} value={currentRole.description} onChange={e => setCurrentRole({...currentRole, description: e.target.value})} className="w-full bg-gray-700 border border-gray-600 rounded-md p-2 text-white text-sm" />
                    <h4 className="text-xs font-semibold uppercase tracking-wide text-gray-400 mt-4">{t('Select Attached Policies')}</h4>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 max-h-48 overflow-y-auto bg-gray-900/50 p-3 rounded-lg border border-gray-700">
                        {policies.map(policy => (
                            <label key={policy.id} className="flex items-center space-x-3 p-2 hover:bg-gray-700 rounded cursor-pointer transition-colors">
                                <input type="checkbox" checked={currentRole.policyIds.includes(policy.id)} onChange={() => handlePolicyChange(policy.id)} className="form-checkbox h-4 w-4 text-indigo-600 bg-gray-800 border-gray-600 rounded" />
                                <span className="text-xs text-gray-300 font-mono">{policy.resource}</span>
                            </label>
                        ))}
                    </div>
                </div>
                <div className="mt-6 flex justify-end">
                    <button onClick={handleSaveRole} className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2 px-6 rounded-full text-sm">{t('Save Role')}</button>
                </div>
            </Modal>
        </div>
    );
};

export const PoliciesView: React.FC<{ data: Policy[]; roles?: Role[]; onRefresh?: () => void }> = ({ data, roles = [], onRefresh }) => {
    const [isModalOpen, setIsModalOpen] = useState(false);
    const [newPolicy, setNewPolicy] = useState({ id: '', resource: '', description: '' });
    const [error, setError] = useState<string | null>(null);
    const [notice, setNotice] = useState<string | null>(null);

    const handleCreate = async (e: React.FormEvent) => {
        e.preventDefault();
        try {
            const created: any = await api.createPolicy(newPolicy);
            setNotice(created?.note || null);
            setError(null);
            setIsModalOpen(false);
            setNewPolicy({ id: '', resource: '', description: '' });
            if (onRefresh) onRefresh();
        } catch (err: any) { setError(err?.message || 'Failed to create policy.'); }
    };

    const handleDelete = async (policy: Policy) => {
        try { await api.deletePolicy(policy.id); setError(null); if (onRefresh) onRefresh(); }
        catch (err: any) { setError(err?.message || 'Failed to delete policy.'); }
    };

    return (
        <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
            <PageHeader title="Access Control Policies">
                <button onClick={() => setIsModalOpen(true)} className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2 px-5 rounded-full flex items-center shadow-lg transition-transform hover:scale-105">
                    <PlusCircle size={18} className="mr-2" />Add Policy
                </button>
            </PageHeader>

            {error && <div className="p-4 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800 rounded-2xl text-xs font-semibold text-red-800 dark:text-red-200">{error}</div>}
            {notice && <div className="p-4 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800 rounded-2xl text-xs font-semibold text-amber-800 dark:text-amber-200">{notice}</div>}
            <div className="text-xs text-gray-400">{t('Policies attached to a role are enforced by the server on matching route categories. Custom resources with no matching route category are stored labels only.')}</div>
            <Table<Policy>
                headers={['Policy ID', 'Target Resource', 'Description', 'Actions']}
                data={data} 
                renderRow={(policy) => (
                    <tr key={policy.id} className="border-b border-gray-700 hover:bg-gray-700/50 transition-colors">
                        <td className="p-3 font-mono text-indigo-300 text-xs font-bold">{policy.id}</td>
                        <td className="p-3 text-gray-300 font-mono text-xs">
                            {policy.resource}
                            <span className={`ml-2 px-2 py-0.5 rounded text-[10px] font-bold ${policy.enforced ? 'bg-emerald-900/40 text-emerald-300' : 'bg-gray-700 text-gray-300'}`}>
                                {policy.enforced ? t('Enforced') : t('Label only')}
                            </span>
                        </td>
                        <td className="p-3 text-gray-300 text-sm">
                            {policy.description}
                            <div className="text-[11px] text-gray-400 mt-1">
                                {t('Attached to:')} {(policy.attachedRoleIds || roles.filter(r => r.policyIds?.includes(policy.id)).map(r => r.id))
                                    .map(id => roles.find(r => r.id === id)?.name || id).join(', ') || t('no roles')}
                            </div>
                        </td>
                        <td className="p-3">
                            {!policy.builtin && (
                                <button onClick={() => handleDelete(policy)} className="p-1.5 hover:bg-red-950/40 text-red-400 rounded transition-colors" title={t('Delete policy')}>
                                    <Trash2 size={16} />
                                </button>
                            )}
                        </td>
                    </tr>
                )} 
            />

            <Modal isOpen={isModalOpen} onClose={() => setIsModalOpen(false)} title="Create Security Policy">
                <form onSubmit={handleCreate} className="space-y-4">
                    <div>
                        <label className="block text-sm font-medium text-gray-300 mb-1">{t('Policy ID')}</label>
                        <input type="text" placeholder="e.g. p5" value={newPolicy.id} onChange={e => setNewPolicy({...newPolicy, id: e.target.value})} className="w-full bg-gray-700 border border-gray-600 rounded-md p-2 text-white text-sm" required />
                    </div>
                    <div>
                        <label className="block text-sm font-medium text-gray-300 mb-1">{t('Target Resource Permission')}</label>
                        <input type="text" placeholder="e.g. write:system_rules" value={newPolicy.resource} onChange={e => setNewPolicy({...newPolicy, resource: e.target.value})} className="w-full bg-gray-700 border border-gray-600 rounded-md p-2 text-white text-sm" required />
                    </div>
                    <div>
                        <label className="block text-sm font-medium text-gray-300 mb-1">{t('Description')}</label>
                        <input type="text" placeholder="e.g. Allows modifying custom rules" value={newPolicy.description} onChange={e => setNewPolicy({...newPolicy, description: e.target.value})} className="w-full bg-gray-700 border border-gray-600 rounded-md p-2 text-white text-sm" required />
                    </div>
                    <div className="flex justify-end pt-4">
                        <button type="submit" className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2 px-6 rounded-full text-sm">{t('Save Policy')}</button>
                    </div>
                </form>
            </Modal>
        </div>
    );
};
