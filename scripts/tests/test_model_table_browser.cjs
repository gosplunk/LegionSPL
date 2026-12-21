/* The four-column design was superseded by the approved three-column model
 * selector workspace. Keep the previous command as a compatibility entrypoint
 * for the complete current behavior suite, including isolated fixtures. */
'use strict';
const path=require('node:path'),{spawnSync}=require('node:child_process');
const result=spawnSync(process.execPath,[path.join(__dirname,'test_models_simple_browser.cjs'),...process.argv.slice(2)],{stdio:'inherit'});
if(result.error)throw result.error;
process.exitCode=result.status===null?1:result.status;
