/*-------------------------------------------------------------------------
 *
 * ruleutils.h
 *		Declarations for ruleutils.c
 *
 * Portions Copyright (c) 1996-2025, PostgreSQL Global Development Group
 * Portions Copyright (c) 1994, Regents of the University of California
 *
 * src/include/utils/ruleutils.h
 *
 *-------------------------------------------------------------------------
 */
#ifndef RULEUTILS_H
#define RULEUTILS_H

#include "nodes/nodes.h"
#include "nodes/parsenodes.h"
#include "nodes/pg_list.h"

struct Plan;					/* avoid including plannodes.h here */
struct PlannedStmt;

/* Flags for pg_get_indexdef_columns_extended() */
#define RULE_INDEXDEF_PRETTY		0x01
#define RULE_INDEXDEF_KEYS_ONLY		0x02	/* ignore included attributes */

extern char *pg_get_indexdef_string(Oid indexrelid);
extern char *pg_get_indexdef_columns(Oid indexrelid, bool pretty);
extern char *pg_get_indexdef_columns_extended(Oid indexrelid,
											  bits16 flags);
extern char *pg_get_querydef(Query *query, bool pretty);

extern char *pg_get_partkeydef_columns(Oid relid, bool pretty);
extern char *pg_get_partconstrdef_string(Oid partitionId, char *aliasname);

extern char *pg_get_constraintdef_command(Oid constraintId);
extern char *deparse_expression(Node *expr, List *dpcontext,
								bool forceprefix, bool showimplicit);
extern List *deparse_context_for(const char *aliasname, Oid relid);
extern List *deparse_context_for_plan_tree(struct PlannedStmt *pstmt,
										   List *rtable_names);
extern List *set_deparse_context_plan(List *dpcontext,
									  struct Plan *plan, List *ancestors);
extern List *select_rtable_names_for_explain(List *rtable,
											 Bitmapset *rels_used);
extern char *get_window_frame_options_for_explain(int frameOptions,
												  Node *startOffset,
												  Node *endOffset,
												  List *dpcontext,
												  bool forceprefix);
extern char *generate_collation_name(Oid collid);
extern char *generate_opclass_name(Oid opclass);
extern char *get_range_partbound_string(List *bound_datums);

extern char *pg_get_statisticsobjdef_string(Oid statextid);

typedef int (*print_pltsql_function_arguments_hook_type) (StringInfo buf,
														  HeapTuple proctup,
														  bool print_table_args,
														  bool print_defaults);
extern PGDLLEXPORT print_pltsql_function_arguments_hook_type print_pltsql_function_arguments_hook;

typedef void (*pltsql_substitute_simple_column_names_hook_type) (RangeTblEntry *rte,
																  char **colnames,
																  int num_cols);
extern PGDLLEXPORT pltsql_substitute_simple_column_names_hook_type pltsql_substitute_simple_column_names_hook;

/*
 * Hook to replace the set operation tree of a query before it is printed,
 * e.g. to cast set operation children whose types differ from their parent's
 */
typedef Query *(*deparse_setop_query_hook_type) (Query *query);
extern PGDLLEXPORT deparse_setop_query_hook_type deparse_setop_query_hook;

#endif							/* RULEUTILS_H */
