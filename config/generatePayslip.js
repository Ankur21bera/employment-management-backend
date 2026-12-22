import PDFDocument from "pdfkit";

export const generatePayslipPDF = (payroll, employee) => {
  return new Promise((resolve, reject) => {
    try {
      const doc = new PDFDocument({
        size: "A4",
        margin: 50,
      });

      const chunks = [];

      doc.on("data", (chunk) => chunks.push(chunk));

      doc.on("end", () => {
        resolve(Buffer.concat(chunks));
      });

      doc.on("error", reject);

      const monthName = new Date(
        payroll.year,
        payroll.month - 1
      ).toLocaleString("en-IN", { month: "long" });

      const formatCurrency = (amount) =>
        `Rs. ${Number(amount || 0).toLocaleString("en-IN")}`;

      doc
        .fontSize(24)
        .font("Helvetica-Bold")
        .text("WorkSphere", { align: "center" });

      doc
        .fontSize(12)
        .font("Helvetica")
        .text("Employee Salary Payslip", { align: "center" });

      doc.moveDown(2);

      doc
        .fontSize(12)
        .font("Helvetica-Bold")
        .text(`Salary Month: ${monthName} ${payroll.year}`);

      doc.moveDown();

      doc.font("Helvetica-Bold").text("Employee Details");

      doc.moveDown(0.5);

      doc.font("Helvetica");

      doc.text(`Employee Name: ${employee.fullName}`);
      doc.text(`Employee ID: ${employee.employeeId}`);
      doc.text(`Email: ${employee.email}`);
      doc.text(`Department: ${employee.department || "-"}`);
      doc.text(`Designation: ${employee.designation || "-"}`);

      doc.moveDown(1.5);

      doc.font("Helvetica-Bold").text("Earnings");

      doc.moveDown(0.5);

      const left = 60;
      const right = 420;

      const addRow = (label, amount) => {
        doc.font("Helvetica").text(label, left);
        doc.text(formatCurrency(amount), right, doc.y - 12, {
          align: "right",
        });
        doc.moveDown(0.5);
      };

      addRow("Basic Salary", payroll.basicSalary);
      addRow("Allowances", payroll.allowances);
      addRow("Bonus", payroll.bonus);

      doc.moveDown();

      doc.font("Helvetica-Bold").text("Deductions");

      doc.moveDown(0.5);

      addRow("Total Deductions", payroll.deductions);

      doc.moveDown(1.5);

      doc
        .fontSize(16)
        .font("Helvetica-Bold")
        .text(`Net Salary: ${formatCurrency(payroll.netSalary)}`, {
          align: "center",
        });

      doc.moveDown(2);

      if (payroll.remarks) {
        doc.fontSize(10).font("Helvetica-Bold").text("Remarks");
        doc.font("Helvetica").text(payroll.remarks);
        doc.moveDown();
      }

      doc
        .fontSize(9)
        .font("Helvetica")
        .text("This is a computer-generated payslip.", {
          align: "center",
        });

      doc.end();
    } catch (error) {
      reject(error);
    }
  });
};
