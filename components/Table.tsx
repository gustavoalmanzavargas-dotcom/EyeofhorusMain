import React from 'react';
import { t, useLanguage } from '../services/i18n';
import { LoadingState, EmptyState } from './UI';

interface TableProps<T> {
  headers: string[];
  data: T[];
  renderRow: (item: T, index: number, onRowClick?: (item: T) => void) => React.ReactNode;
  onRowClick?: (item: T) => void;
  tableClassName?: string;
  /** Phase 57: show the shared loading partial instead of an empty
   *  table while the first fetch is in flight. */
  loading?: boolean;
  /** Phase 57: empty-state copy (defaults to the existing message). */
  emptyMessage?: string;
}

export function Table<T>({ headers, data, renderRow, onRowClick, tableClassName = '', loading = false, emptyMessage }: TableProps<T>) {
  useLanguage();
  return (
    <div className="bg-white dark:bg-gray-800/90 rounded-2xl shadow-sm overflow-hidden border border-slate-200/80 dark:border-gray-800">
      <div className="overflow-x-auto">
        <table className={`w-full text-left text-sm text-slate-800 dark:text-gray-200 ${tableClassName}`}>
            <thead className="bg-slate-50 dark:bg-gray-900/60 text-[11px] font-bold text-slate-500 dark:text-gray-400 uppercase tracking-wider border-b border-slate-200 dark:border-gray-800">
                <tr>{headers.map(h => <th key={h} scope="col" className="p-3.5 px-4 whitespace-nowrap">{t(h)}</th>)}</tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-gray-800/70">
                {loading && data.length === 0 ? (
                    <tr><td colSpan={headers.length}><LoadingState /></td></tr>
                ) : data.length > 0 ? (
                    data.map((item, index) => renderRow(item, index, onRowClick))
                ) : (
                    <tr>
                        <td colSpan={headers.length}>
                            <EmptyState message={emptyMessage || t('No data available')} />
                        </td>
                    </tr>
                )}
            </tbody>
        </table>
      </div>
    </div>
  );
}
