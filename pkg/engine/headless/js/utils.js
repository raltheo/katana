// This file contains utility JS functions that are utilised by
// the main crawling JS code to perform actions.
(function initUtilityFunctions() {
    // A <form> exposes each named control as a property that shadows the
    // form's own DOM properties ([LegacyOverrideBuiltIns]): with
    // <input name="type"> form.type is that input, with <input name="id">
    // form.id is an element, and so on. Serializing such a form handed DOM
    // nodes to Go fields that expect strings or booleans and the inventory of
    // the whole page failed. Forms are therefore read from the prototype
    // chain, where named controls cannot reach; every other node is read
    // exactly as before. The natives are captured before any page script.
    const nativeToString = Object.prototype.toString;
    const nativeGetPrototypeOf = Object.getPrototypeOf;
    const nativeGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;

    const isFormNode = function (node) {
      return node != null && nativeToString.call(node) === '[object HTMLFormElement]';
    };

    // domProp reads node[name] as the DOM defines it.
    const domProp = function (node, name) {
      if (!isFormNode(node)) return node[name];
      for (let proto = nativeGetPrototypeOf(node); proto; proto = nativeGetPrototypeOf(proto)) {
        const desc = nativeGetOwnPropertyDescriptor(proto, name);
        if (!desc) continue;
        if (typeof desc.get === 'function') return desc.get.call(node);
        return desc.value;
      }
      return undefined;
    };

    // domCall calls the DOM method node[name](...args).
    const domCall = function (node, name, ...args) {
      return domProp(node, name).apply(node, args);
    };

    // Custom elements may expose any value under these names. Go reads
    // strings and booleans: keep those as they are and coerce the rest
    // (hidden="until-found" reads as the string "until-found").
    const asOptionalString = function (value) {
      if (typeof value === 'string') return value;
      if (typeof value === 'number' || typeof value === 'boolean') return String(value);
      return undefined;
    };
    const asOptionalBool = function (value) {
      if (value === undefined || value === null || typeof value === 'boolean') return value;
      return Boolean(value);
    };

    // getElementAttributes returns the attributes of an element
    window.getElementAttributes = function (element) {
      const attrs = {};
      for (let attr of domProp(element, 'attributes')) {
        attrs[attr.name] = attr.value;
      }
      return attrs;
    };
  
    // isOffScreen reports that no scroll position can show the element: all of
    // its boxes are left of or above the origin of the page. Anything that
    // could still bring it into view (an inner scroller that is not at its
    // start, right-to-left scrolling, a running animation) answers false.
    const isOffScreen = function (el, rects) {
      try {
        const doc = domProp(el, 'ownerDocument');
        const view = doc.defaultView;
        const boxes = Array.from(rects).filter((rect) => rect.width > 0 && rect.height > 0);
        if (boxes.length === 0) return false;
        const outside = boxes.every((rect) =>
          rect.right + Math.max(0, view.scrollX) <= 0 ||
          rect.bottom + Math.max(0, view.scrollY) <= 0);
        if (!outside) return false;
        let node = el;
        for (let guard = 0; node && guard < 1000; guard++) {
          if (domProp(node, 'nodeType') === Node.ELEMENT_NODE) {
            if (view.getComputedStyle(node).direction === 'rtl') return false;
            if (node !== doc.scrollingElement &&
              (domProp(node, 'scrollLeft') !== 0 || domProp(node, 'scrollTop') !== 0)) return false;
            const animations = domCall(node, 'getAnimations');
            if (animations.some((animation) => animation.playState !== 'finished')) return false;
          }
          node = domProp(node, 'assignedSlot') || domProp(node, 'parentNode') || node.host || null;
        }
        return true;
      } catch (_) {
        return false;
      }
    };

    // _elementDataFromElement returns the data for an element
    window._elementDataFromElement = function (el) {
      let visible = false;
      let pointerEventsNone = false;
      let offScreen = false;
      let cursor = '';
      const hidden = domProp(el, 'hidden');
      try {
        const style = domProp(el, 'ownerDocument').defaultView.getComputedStyle(el);
        pointerEventsNone = style.pointerEvents === 'none';
        cursor = String(style.cursor || '');
        const rects = domCall(el, 'getClientRects');
        visible = !hidden &&
          style.display !== 'none' &&
          style.visibility !== 'hidden' &&
          style.visibility !== 'collapse' &&
          Number(style.opacity || 1) > 0 &&
          rects.length > 0 &&
          Array.from(rects).some((rect) => rect.width > 0 && rect.height > 0);
        if (visible && typeof domProp(el, 'checkVisibility') === 'function') {
          visible = domCall(el, 'checkVisibility', {
            checkOpacity: true,
            checkVisibilityCSS: true,
          });
        }
        offScreen = Boolean(visible) && isOffScreen(el, rects);
      } catch (_) {}
      const classList = domProp(el, 'classList');
      const className = domProp(el, 'className');
      const value = domProp(el, 'value');
      const disabled = Boolean(
        domProp(el, 'disabled') ||
        domCall(el, 'hasAttribute', 'disabled') ||
        ['true', '1'].includes(String(domCall(el, 'getAttribute', 'aria-disabled') || '').toLowerCase()) ||
        classList.contains('cursor-not-allowed')
      );
      return {
        tagName: asOptionalString(domProp(el, 'tagName')),
        id: asOptionalString(domProp(el, 'id')),
        classes: typeof className === 'string' ? className : Array.from(classList).join(' '),
        attributes: window.getElementAttributes(el),
        hidden: asOptionalBool(hidden),
        visible: visible,
        cursor: cursor,
        pointerEventsNone: pointerEventsNone || classList.contains('pointer-events-none'),
        offScreen: offScreen,
        disabled: disabled,
        outerHTML: asOptionalString(domProp(el, 'outerHTML')),
        name: asOptionalString(domProp(el, 'name')),
        type: asOptionalString(domProp(el, 'type')),
        value: value != null ? String(value) : '',
        textContent: domProp(el, 'textContent').trim(),
        xpath: window.getXPath(el),
        cssSelector: window.getCssPath(el),
        deepLocator: window.getDeepLocator(el),
        documentURL: String(domProp(el, 'ownerDocument')?.location?.href || ''),
      };
    };

    // getDeepLocator builds a selector path that can cross open shadow roots
    // and same-origin iframe documents. Each selector is relative to the root
    // selected by the preceding step.
    window.getDeepLocator = function (el) {
      if (!el || domProp(el, 'nodeType') !== Node.ELEMENT_NODE) return [];
      const locator = [{ type: 'element', selector: window.getCssPath(el) }];
      let root = domCall(el, 'getRootNode');
      const seen = new Set();
      while (root && root !== document && !seen.has(root)) {
        seen.add(root);
        if (root.nodeType === Node.DOCUMENT_FRAGMENT_NODE && root.host) {
          locator.unshift({ type: 'shadow', selector: window.getCssPath(root.host) });
          root = root.host.getRootNode();
          continue;
        }
        if (root.nodeType === Node.DOCUMENT_NODE) {
          let frame = null;
          try { frame = root.defaultView?.frameElement || null; } catch (_) {}
          if (!frame) break;
          locator.unshift({ type: 'iframe', selector: window.getCssPath(frame) });
          root = frame.getRootNode();
          continue;
        }
        break;
      }
      return locator;
    };

    window.getElementFromDeepLocator = function (locator) {
      try {
        if (!Array.isArray(locator) || locator.length === 0) return null;
        let root = document;
        for (const step of locator) {
          if (!step || !step.selector || !root?.querySelector) return null;
          const element = root.querySelector(step.selector);
          if (!element) return null;
          if (step.type === 'shadow') {
            root = element.shadowRoot;
          } else if (step.type === 'iframe') {
            root = element.contentDocument;
          } else if (step.type === 'element') {
            return element;
          } else {
            return null;
          }
          if (!root) return null;
        }
      } catch (_) {}
      return null;
    };

    window.getElementDataFromDeepLocator = function (locator) {
      const element = window.getElementFromDeepLocator(locator);
      return element ? window._elementDataFromElement(element) : null;
    };

    // Visit the top document, every open shadow root and every accessible
    // same-origin iframe. Cross-origin frames remain observable through CDP
    // network capture but cannot safely expose their DOM to page JavaScript.
    window.forEachDeepRoot = function (callback) {
      const seen = new Set();
      const visit = (root) => {
        if (!root || seen.has(root) || !root.querySelectorAll) return;
        seen.add(root);
        callback(root);
        let elements = [];
        try { elements = Array.from(root.querySelectorAll('*')); } catch (_) {}
        for (const element of elements) {
          if (element.shadowRoot) visit(element.shadowRoot);
          if (element.tagName === 'IFRAME') {
            try { if (element.contentDocument) visit(element.contentDocument); } catch (_) {}
          }
        }
      };
      visit(document);
    };
  
    // getAllElements returns all the elements for a query
    // selector on the page
    window.getAllElements = function (selector) {
      const results = [];
      const seen = new Set();
      window.forEachDeepRoot((root) => {
        let elements = [];
        try { elements = root.querySelectorAll(selector); } catch (_) {}
        for (const el of elements) {
          if (seen.has(el)) continue;
          seen.add(el);
          // One element that cannot be described must not hide the others.
          try { results.push(window._elementDataFromElement(el)); } catch (_) {}
        }
      });
      return results;
    };

    window.getElementFromXPath = function (xpath) {
      try {
        const element = document
          .evaluate(xpath, document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null)
          .singleNodeValue;
        return element ? _elementDataFromElement(element) : null;
      } catch (_) {
        return null;
      }
    }
  
    // getAllElementsWithEventListeners returns all the elements
    // on the page along with their event listeners
    // TODO: Is it optimized? or do we need to do something else?
    window.getAllElementsWithEventListeners = function () {
      const elementsWithListeners = [];
      window.forEachDeepRoot((root) => {
        for (const el of root.querySelectorAll('*')) {
          // One element that cannot be described must not hide the others.
          try {
            const listeners = getEventListeners(el);
            if (listeners && listeners.length) {
              elementsWithListeners.push({
                element: window._elementDataFromElement(el),
                listeners: listeners,
              });
            }
          } catch (_) {}
        }
      });
      return elementsWithListeners;
    };

    window.getAllRegisteredEventListeners = function () {
      const results = [];
      const seenWindows = new Set();
      window.forEachDeepRoot((root) => {
        const frameWindow = root.nodeType === Node.DOCUMENT_NODE
          ? root.defaultView
          : root.ownerDocument?.defaultView;
        if (!frameWindow || seenWindows.has(frameWindow)) return;
        seenWindows.add(frameWindow);
        let registered = [];
        try { registered = frameWindow.__eventListeners || []; } catch (_) {}
        for (const item of registered) {
          const target = item.targetElement;
          const element = target?.isConnected
            ? window._elementDataFromElement(target)
            : item.element;
          if (!element) continue;
          results.push({
            element,
            type: item.type,
            listener: item.listener,
            options: item.options || {},
          });
        }
      });
      return results;
    };
  
    // getEventListeners returns all the event listeners
    // attached to an element
    function getEventListeners(element) {
      const listeners = [];
      for (let event in element) {
        if (event.startsWith("on")) {
          let listener = element[event];
          // A form control named like the handler (name="onsubmit") shadows it.
          if (typeof listener !== "function" && isFormNode(element)) {
            listener = domProp(element, event);
          }
          if (typeof listener === "function") {
            listeners.push({
              type: event,
              listener: listener.toString(),
            });
          }
        }
      }
      return listeners;
    }
  
    // getAllForms returns all the forms on the page
    // along with their elements
    window.getAllForms = function () {
      const allForms = [];
      window.forEachDeepRoot((root) => {
        try { allForms.push(...root.querySelectorAll('form, div.form')); } catch (_) {}
      });
      const describeAll = (elements) => {
        const described = [];
        for (const el of elements) {
          try { described.push(_elementDataFromElement(el)); } catch (_) {}
        }
        return described;
      };
      const results = [];
      for (const form of allForms) {
        // One form that cannot be described must not hide the others.
        try {
          const className = domProp(form, 'className');
          const action = domProp(form, 'action');
          const elements = domProp(form, 'elements');
          results.push({
            tagName: asOptionalString(domProp(form, 'tagName')),
            id: asOptionalString(domProp(form, 'id')),
            classes: typeof className === 'string' ? className : Array.from(domProp(form, 'classList')).join(' '),
            attributes: window.getElementAttributes(form),
            outerHTML: asOptionalString(domProp(form, 'outerHTML')),
            action: action ? String(action) : '',
            method: asOptionalString(domProp(form, 'method')),
            xpath: window.getXPath(form),
            cssSelector: window.getCssPath(form),
            deepLocator: window.getDeepLocator(form),
            elements: elements ?
              describeAll(Array.from(elements)) :
              describeAll(Array.from(domCall(form, 'querySelectorAll', 'input, select, textarea, button'))),
          });
        } catch (_) {}
      }
      return results;
    };
  
    // Copyright (C) Chrome Authors
    // The below code is part of the Chrome DevTools project
    // and is adapted from there.
  
    // Utility to get the CSS selector path for an element.
    window.getCssPath = function (node, optimized = false) {
      if (domProp(node, 'nodeType') !== Node.ELEMENT_NODE) return "";
  
      const steps = [];
      let contextNode = node;
      while (contextNode) {
        const step = window._cssPathStep(
          contextNode,
          optimized,
          contextNode === node
        );
        if (!step) break; // Error - bail out early.
        steps.push(step.value);
        if (step.optimized) break;
        contextNode = domProp(contextNode, 'parentNode');
      }
  
      steps.reverse();
      return steps.join(" > ");
    };
  
    // Utility to get the XPath for an element.
    window.getXPath = function (node, optimized = false) {
      if (domProp(node, 'nodeType') === Node.DOCUMENT_NODE) return "/";
  
      const steps = [];
      let contextNode = node;
      while (contextNode) {
        const step = window._xPathValue(contextNode, optimized);
        if (!step) break; // Error - bail out early.
        steps.push(step.value);
        if (step.optimized) break;
        contextNode = domProp(contextNode, 'parentNode');
      }
  
      steps.reverse();
      return (steps.length && steps[0].optimized ? "" : "/") + steps.join("/");
    };
  
    // Helper to create a step in the CSS path.
    window._cssPathStep = function (node, optimized, isTargetNode) {
      if (domProp(node, 'nodeType') !== Node.ELEMENT_NODE) return null;
  
      const id = domCall(node, 'getAttribute', "id");
      if (optimized) {
        if (id) return {
          value: `#${window.escapeIdentifierIfNeeded(id)}`,
          optimized: true,
        };
        const nodeNameLower = domProp(node, 'nodeName').toLowerCase();
        if (
          nodeNameLower === "body" ||
          nodeNameLower === "head" ||
          nodeNameLower === "html"
        )
          return { value: domProp(node, 'nodeName'), optimized: true };
      }
      const nodeName = domProp(node, 'nodeName');
  
      if (id) return {
        value: `${nodeName}#${window.escapeIdentifierIfNeeded(id)}`,
        optimized: true,
      };
      const parent = domProp(node, 'parentNode');
      if (!parent || domProp(parent, 'nodeType') === Node.DOCUMENT_NODE)
        return { value: nodeName, optimized: true };
  
      const prefixedOwnClassNamesArray = window.prefixedElementClassNames(node);
      let needsClassNames = false;
      let needsNthChild = false;
      let ownIndex = -1;
      let elementIndex = -1;
      const siblings = domProp(parent, 'children');
      for (
        let i = 0;
        (ownIndex === -1 || !needsNthChild) && i < siblings.length;
        ++i
      ) {
        const sibling = siblings[i];
        if (domProp(sibling, 'nodeType') !== Node.ELEMENT_NODE) continue;
        elementIndex += 1;
        if (sibling === node) {
          ownIndex = elementIndex;
          continue;
        }
        if (needsNthChild) continue;
        if (domProp(sibling, 'nodeName').toLowerCase() !== nodeName.toLowerCase()) continue;
  
        needsClassNames = true;
        const ownClassNames = new Set(prefixedOwnClassNamesArray);
        if (!ownClassNames.size) {
          needsNthChild = true;
          continue;
        }
        const siblingClassNamesArray = window.prefixedElementClassNames(sibling);
        for (let j = 0; j < siblingClassNamesArray.length; ++j) {
          const siblingClass = siblingClassNamesArray[j];
          if (!ownClassNames.has(siblingClass)) continue;
          ownClassNames.delete(siblingClass);
          if (!ownClassNames.size) {
            needsNthChild = true;
            break;
          }
        }
      }
  
      let result = nodeName;
      if (
        isTargetNode &&
        nodeName.toLowerCase() === "input" &&
        domCall(node, 'getAttribute', "type") &&
        !domCall(node, 'getAttribute', "id") &&
        !domCall(node, 'getAttribute', "class")
      )
        result += '[type="' + domCall(node, 'getAttribute', "type") + '"]';
      if (needsNthChild) {
        result += `:nth-child(${ownIndex + 1})`;
      } else if (needsClassNames) {
        for (const prefixedName of prefixedOwnClassNamesArray)
          result += "." + window.escapeIdentifierIfNeeded(prefixedName.substr(1));
      }
  
      return { value: result, optimized: false };
    };
  
    // Helper to get class names prefixed with '$' for mapping purposes.
    window.prefixedElementClassNames = function (node) {
      const classAttribute = domCall(node, 'getAttribute', "class");
      if (!classAttribute) return [];
  
      return classAttribute
        .split(/\s+/g)
        .filter(Boolean)
        .map(function (name) {
          return "$" + name;
        });
    };
  
    // Helper to escape identifiers for use in CSS selectors.
    window.escapeIdentifierIfNeeded = function (ident) {
      if (window.isCSSIdentifier(ident)) return ident;
      const shouldEscapeFirst = /^(?:[0-9]|-[0-9-]?)/.test(ident);
      const lastIndex = ident.length - 1;
      return ident.replace(/./g, function (c, i) {
        return (shouldEscapeFirst && i === 0) || !window.isCSSIdentChar(c)
          ? window.escapeAsciiChar(c, i === lastIndex)
          : c;
      });
    };
  
    // Helper to determine if a character is valid in a CSS identifier.
    window.isCSSIdentChar = function (c) {
      if (/[a-zA-Z0-9_-]/.test(c)) return true;
      return c.charCodeAt(0) >= 0xa0;
    };
  
    // Helper to determine if a string is a valid CSS identifier.
    window.isCSSIdentifier = function (value) {
      return /^-{0,2}[a-zA-Z_][a-zA-Z0-9_-]*$/.test(value);
    };
  
    // Helper to escape ASCII characters for use in CSS selectors.
    window.escapeAsciiChar = function (c, isLast) {
      return (
        "\\" + c.charCodeAt(0).toString(16).padStart(2, "0") + (isLast ? "" : " ")
      );
    };
  
    // Helper to get the XPath step for a node.
    window._xPathValue = function (node, optimized) {
      let ownValue;
      const ownIndex = window._xPathIndex(node);
      if (ownIndex === -1) return null;
  
      const nodeType = domProp(node, 'nodeType');
      switch (nodeType) {
        case Node.ELEMENT_NODE:
          if (optimized && domCall(node, 'getAttribute', "id"))
            return {
              value: `//*[@id="${domCall(node, 'getAttribute', "id")}"]`,
              optimized: true,
            };
          ownValue = domProp(node, 'localName');
          break;
        case Node.ATTRIBUTE_NODE:
          ownValue = "@" + node.nodeName;
          break;
        case Node.TEXT_NODE:
        case Node.CDATA_SECTION_NODE:
          ownValue = "text()";
          break;
        case Node.PROCESSING_INSTRUCTION_NODE:
          ownValue = "processing-instruction()";
          break;
        case Node.COMMENT_NODE:
          ownValue = "comment()";
          break;
        case Node.DOCUMENT_NODE:
          ownValue = "";
          break;
        default:
          ownValue = "";
          break;
      }
  
      if (ownIndex > 0) ownValue += `[${ownIndex}]`;
  
      return { value: ownValue, optimized: nodeType === Node.DOCUMENT_NODE };
    };
  
    // Helper to get the XPath index for a node.
    window._xPathIndex = function (node) {
      function areNodesSimilar(left, right) {
        if (left === right) return true;
        const leftNodeType = domProp(left, 'nodeType');
        const rightNodeType = domProp(right, 'nodeType');
  
        if (
          leftNodeType === Node.ELEMENT_NODE &&
          rightNodeType === Node.ELEMENT_NODE
        )
          return domProp(left, 'localName') === domProp(right, 'localName');
  
        if (leftNodeType === rightNodeType) return true;
  
        const leftType =
          leftNodeType === Node.CDATA_SECTION_NODE
            ? Node.TEXT_NODE
            : leftNodeType;
        const rightType =
          rightNodeType === Node.CDATA_SECTION_NODE
            ? Node.TEXT_NODE
            : rightNodeType;
        return leftType === rightType;
      }
  
      const parentNode = domProp(node, 'parentNode');
      const siblings = parentNode ? domProp(parentNode, 'children') : null;
      if (!siblings) return 0;
      let hasSameNamedElements = false;
      for (let i = 0; i < siblings.length; ++i) {
        if (areNodesSimilar(node, siblings[i]) && siblings[i] !== node) {
          hasSameNamedElements = true;
          break;
        }
      }
      if (!hasSameNamedElements) return 0;
      let ownIndex = 1;
      for (let i = 0; i < siblings.length; ++i) {
        if (areNodesSimilar(node, siblings[i])) {
          if (siblings[i] === node) return ownIndex;
          ++ownIndex;
        }
      }
      return -1;
    };
  })();
