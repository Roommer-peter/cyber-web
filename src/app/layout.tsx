import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ປອດໄພ | ຈັດການບັນຊີ ແລະ ຂໍ້ມູນ",
  description: "ລະບົບຈັດການບັນຊີ ແລະ ຄັງຂໍ້ມູນສ່ວນຕົວຢ່າງປອດໄພ",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="lo">
      <body>{children}</body>
    </html>
  );
}
