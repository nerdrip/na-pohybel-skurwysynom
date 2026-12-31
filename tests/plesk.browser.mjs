// Run only against the synthetic pages prepared by tests/plesk.py --ui.
// Chromium's DevTools pipe needs no listening socket or external modules.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {mkdtempSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';

const dir = resolve(process.argv[2]);
const profile = mkdtempSync(resolve(tmpdir(), 'nps-ui-'));
const browser = spawn(process.env.CHROMIUM || 'chromium', [
    '--headless', '--disable-gpu', '--disable-dev-shm-usage', '--no-first-run',
    '--disable-background-networking', '--remote-debugging-pipe',
    '--user-data-dir=' + profile,
    ...(process.env.NPS_CONTAINER === '1' ? ['--no-sandbox'] : []),
], {stdio:['ignore','ignore','inherit','pipe','pipe']});
browser.once('close', () => rmSync(profile, {recursive:true, force:true}));
const pending = new Map();
let number = 0, sessionId, buffer = '';
const failures = [];
browser.stdio[4].setEncoding('utf8');
browser.stdio[4].on('data', chunk => {
    const parts = (buffer + chunk).split('\0');
    buffer = parts.pop();
    for (const part of parts) {
        const message = JSON.parse(part);
        if (message.method === 'Runtime.exceptionThrown') failures.push(message.params.exceptionDetails.text);
        const handler = pending.get(message.id);
        if (handler) {
            pending.delete(message.id);
            handler(message);
        }
    }
});

const call = (method, params = {}) => new Promise((ok, fail) => {
    const id = ++number;
    const timeout = setTimeout(() => fail(new Error(method + ' timeout')), 10000);
    pending.set(id, response => {
        clearTimeout(timeout);
        if(response.error) fail(new Error(response.error.message));
        else ok(response.result);
    });
    browser.stdio[3].write(JSON.stringify({id, method, params, sessionId}) + '\0');
});

async function evaluate(expression) {
    const answer = await call('Runtime.evaluate', {expression, returnByValue:true});
    assert.equal(answer.exceptionDetails, undefined, answer.exceptionDetails?.text);
    return answer.result.value;
}

async function open(page, width, height) {
    await call('Emulation.setDeviceMetricsOverride', {width,height,deviceScaleFactor:1,mobile:false});
    await call('Page.navigate', {url:pathToFileURL(resolve(dir, page+'.html')).href});
    for (let i=0; i<100; i++) {
        await new Promise(resolve => setTimeout(resolve,30));
        if (await evaluate("document.readyState === 'complete' && document.querySelector('#nps')?.dataset.enhanced === '1'")) return;
    }
    throw new Error('page did not initialize');
}

async function snapshot(name, width, height) {
    const img = await call('Page.captureScreenshot',{format:'png',clip:{x:0,y:0,width,height,scale:1}});
    writeFileSync(resolve(dir,name+'.png'),Buffer.from(img.data,'base64'));
}

try {
    const {targetId} = await call('Target.createTarget',{url:'about:blank'});
    sessionId = (await call('Target.attachToTarget',{targetId,flatten:true})).sessionId;
    await call('Runtime.enable');
    await call('Page.enable');
    console.log((await call('Browser.getVersion')).product);
    for(const lang of ['en','pl']) for(const width of [360,1280]) {
        await open(lang,width,940);
        assert.equal(await evaluate("document.querySelector('#nps').lang"),lang);
        assert.equal(await evaluate("document.querySelector('.nps-case[open] [data-report]') !== null"),true);
        assert.equal(await evaluate("document.querySelectorAll('#nps img').length"),0);
        await snapshot(lang+'-'+width,width,940);
        assert.equal(await evaluate(`(() => {
            const field = document.querySelector('#nps-cases [data-field=search]');
            field.value='systemd'; field.dispatchEvent(new Event('input',{bubbles:true}));
            return document.querySelectorAll('.nps-case:not([hidden])').length;
        })()`),1);
        for (const panel of ['cases','health','delivery','updates','tools']) {
            const result = await evaluate(`(() => {
                document.querySelector('nav a[href="#nps-${panel}"]').click();
                return [document.querySelector('[data-panel]:not([hidden])').id,
                    document.documentElement.scrollWidth - document.documentElement.clientWidth];
            })()`);
            assert.deepEqual(result,['nps-'+panel,0]);
        }
        assert.equal(await evaluate(`(() => {
            for(const [field,value] of Object.entries({search:'WazUH',group:'sensors',stage:'P1',status:'hint',adapter:'inactive'})) {
                const f = document.querySelector('#nps-tools [data-field='+field+']');
                f.value=value;
                f.dispatchEvent(new Event('input',{bubbles:true}));
            }
            return document.querySelector('#nps-tools [data-count]').textContent;
        })()`),'1');
        assert.equal(await evaluate(`(() => {
            const f = document.querySelector('#nps-tools [data-field=stage]');
            f.value='P0'; f.dispatchEvent(new Event('input',{bubbles:true}));
            return document.querySelector('#nps-tools [data-empty]').hidden;
        })()`),false);
        assert.equal(await evaluate(`(() => {
            const now=Date.now(); Date.now=()=>now+65000;
            document.dispatchEvent(new Event('visibilitychange'));
            return document.querySelectorAll('[data-current]:not([hidden])').length;
        })()`),0);
        console.log('PASS',lang,width,'navigation, filters, expiry, escaping, layout');
    }
    await open('missing',1024,768);
    assert.equal(await evaluate("document.querySelectorAll('.nps-case').length"),0);
    assert.equal(await evaluate("document.querySelectorAll('.nps-catalog article').length"),196);
    await evaluate("document.querySelector('nav a[href=\"#nps-tools\"]').click()");
    await snapshot('1',1024,768);
    assert.deepEqual(failures,[]);
    // The local extension symbol follows the shield and N of design/NPS.html.
    for(const px of [32,64,128]){
        const data = await evaluate(`(() => {
            const canvas = document.createElement('canvas');
            canvas.width = canvas.height = ${px};
            const c=canvas.getContext('2d');
            c.scale(${px}/40,${px}/40);
            c.fillStyle='#102937';
            c.fill(new Path2D('M20 0 L38 7 V21 Q36 32 20 40 Q4 32 2 21 V7 Z'));
            c.lineCap=c.lineJoin='round'; c.lineWidth=4;
            c.strokeStyle='#67e7c7'; c.stroke(new Path2D('M12 26 V12 L28 26 V12'));
            return canvas.toDataURL('image/png').split(',')[1];
        })()`);
        writeFileSync(resolve(dir,px+'x'+px+'.png'),Buffer.from(data,'base64'));
    }
} finally {
    browser.kill();
}
