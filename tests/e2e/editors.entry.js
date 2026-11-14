// Real editor engines the supported chat apps are built on, bundled once for the mock service
// pages. Every mount returns getText(), which reads the editor's *model* (what the app would send),
// not the DOM, so a DOM-only replacement that the model ignores is caught by the tests.
import Quill from 'quill';
import { createEditor as createLexical, $getRoot, KEY_ENTER_COMMAND, COMMAND_PRIORITY_HIGH } from 'lexical';
import { registerPlainText } from '@lexical/plain-text';
import { createEditor as createSlate, Node as SlateNode } from 'slate';
import { Slate, Editable, withReact } from 'slate-react';
import { withHistory } from 'slate-history';
import React, { useState } from 'react';
import { createRoot } from 'react-dom/client';
import { EditorState } from 'prosemirror-state';
import { EditorView } from 'prosemirror-view';
import { schema } from 'prosemirror-schema-basic';
import { keymap } from 'prosemirror-keymap';
import { baseKeymap, splitBlock } from 'prosemirror-commands';
import { InlineEditor, Essentials, Paragraph } from 'ckeditor5';
import * as rooster from 'roosterjs';

const plainEnter = e => e.key === 'Enter' && !e.shiftKey && !e.ctrlKey && !e.metaKey && !e.altKey;

window.SMPEditors = {
  // Slack's composer is Quill-derived.
  quill(el, { onEnter }) {
    const quill = new Quill(el, {
      modules: { keyboard: { bindings: { send: { key: 'Enter', shiftKey: false, handler() { onEnter(); return false; } } } } },
    });
    return { root: quill.root, quill, getText: () => quill.getText().replace(/\n$/, '') };
  },

  // WhatsApp Web composer is Lexical.
  lexical(el, { onEnter }) {
    const editor = createLexical({ namespace: 'compose', onError: e => { throw e; } });
    editor.setRootElement(el);
    registerPlainText(editor);
    editor.registerCommand(KEY_ENTER_COMMAND, event => {
      if (!event || event.shiftKey) return false;
      event.preventDefault();
      onEnter();
      return true;
    }, COMMAND_PRIORITY_HIGH);
    return { root: el, getText: () => editor.getEditorState().read(() => $getRoot().getTextContent()) };
  },

  // Discord's composer is Slate + React; the app sends from Slate's value.
  slate(el, { onEnter, attrs = {} }) {
    const editor = withHistory(withReact(createSlate()));
    const initial = [{ type: 'paragraph', children: [{ text: '' }] }];
    function Composer() {
      return React.createElement(Slate, { editor, initialValue: initial },
        React.createElement(Editable, {
          ...attrs,
          className: 'markup slateTextArea',
          onKeyDown: e => { if (plainEnter(e)) { e.preventDefault(); onEnter(); } },
        }));
    }
    createRoot(el).render(React.createElement(Composer));
    return { getText: () => editor.children.map(n => SlateNode.string(n)).join('\n') };
  },

  // ChatGPT / Claude style composers are ProseMirror.
  prosemirror(el, { onEnter, attrs = {} }) {
    const view = new EditorView(el, {
      attributes: attrs,
      state: EditorState.create({
        schema,
        plugins: [keymap({ Enter: () => { onEnter(); return true; }, 'Shift-Enter': splitBlock }), keymap(baseKeymap)],
      }),
    });
    return { root: view.dom, getText: () => view.state.doc.textBetween(0, view.state.doc.content.size, '\n') };
  },

  // Teams' composer is CKEditor 5; the app sends the editor's HTML data.
  async ckeditor(el, { onEnter }) {
    const editor = await InlineEditor.create(el, { licenseKey: 'GPL', plugins: [Essentials, Paragraph] });
    editor.editing.view.document.on('enter', (evt, data) => {
      if (data.isSoft) return;
      data.preventDefault();
      evt.stop();
      onEnter();
    }, { priority: 'high' });
    return { root: el, getText: () => editor.getData() };
  },

  // Outlook on the web composes with RoosterJS.
  rooster(el) {
    const editor = new rooster.Editor(el);
    return { root: el, getText: () => rooster.exportContent(editor, 'PlainText') };
  },

  // Mattermost / Rocket.Chat style: a React-controlled <textarea>; the app sends React state.
  reactTextarea(el, { onEnter, attrs = {} }) {
    let current = '';
    function Box() {
      const [value, setValue] = useState('');
      current = value;
      return React.createElement('textarea', {
        ...attrs, value,
        onChange: e => setValue(e.target.value),
        onKeyDown: e => { if (plainEnter(e)) { e.preventDefault(); onEnter(); } },
      });
    }
    createRoot(el).render(React.createElement(Box));
    return { getText: () => current };
  },
};
