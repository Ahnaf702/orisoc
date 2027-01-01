import "@testing-library/jest-dom/vitest";

import { configure } from "@testing-library/react";

// The first page of a test loads its code, which takes longer on a busy computer.
configure({ asyncUtilTimeout: 4000 });
